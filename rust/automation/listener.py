"""Coalesce authenticated push notifications into a single local build check."""
import asyncio
import logging
import os
from pathlib import Path
import re
import ssl
import stat

from websockets.exceptions import SecurityError
from websockets import connect as Connect


LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ENDPOINT = re.compile(rf"wss://{LABEL}\.{LABEL}\.workers\.dev/listen")
PENDING = Path("/run/puakiller-queue/pending")
MIN_INTERVAL = 3
# The library's debug traces may contain handshake headers or frame contents.
SOCKET_LOG = logging.getLogger("puakiller.events.socket")
SOCKET_LOG.disabled = True


class DirectConnect(Connect):
    def handle_redirect(self, uri):
        raise SecurityError("Relay redirects are disabled")


def configuration():
    url = os.environ["RELAY_URL"]
    if not ENDPOINT.fullmatch(url):
        raise ValueError("Invalid relay endpoint")
    credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "socket_token"
    token = credential.read_text(encoding="ascii").rstrip("\r\n")
    if not re.fullmatch(r"[a-zA-Z0-9._~+/-]{32,512}={0,2}", token):
        raise ValueError("Invalid relay credential")
    return url, token


class Pending:
    """Keep the rate limit across reconnects. Only the builder clears the flag."""

    def __init__(self):
        self.next_write = 0.0

    @staticmethod
    def queued():
        try:
            info = PENDING.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise OSError("Invalid pending file")
        return True

    async def request(self):
        # An existing flag means the builder hasn't started its next fetch yet.
        if self.queued():
            return
        loop = asyncio.get_running_loop()
        delay = self.next_write - loop.time()
        if delay > 0:
            await asyncio.sleep(delay)
        try:
            PENDING.touch(mode=0o600, exist_ok=False)
        except FileExistsError:
            if not self.queued():
                raise
        else:
            self.next_write = loop.time() + MIN_INTERVAL
            print("Library check queued.", flush=True)


async def receive(socket, pending):
    if await asyncio.wait_for(socket.recv(), timeout=15) != "ready":
        await socket.close(code=1002)
        return
    print("Relay ready.", flush=True)
    async for message in socket:
        if message == "check":
            await pending.request()
            await socket.send("ack")
        elif message == "ping":
            await socket.send("pong")
            print("Relay ping answered.", flush=True)
        else:
            await socket.close(code=1002)
            return


async def listen(url, token):
    tls = ssl.create_default_context()
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    pending = Pending()
    delay = 1
    loop = asyncio.get_running_loop()
    while True:
        started = loop.time()
        try:
            async with DirectConnect(
                url, ssl=tls, extra_headers={"Authorization": f"Bearer {token}"},
                logger=SOCKET_LOG, compression=None, max_size=32, max_queue=8,
                open_timeout=10, close_timeout=5, ping_interval=20, ping_timeout=20,
            ) as socket:
                await receive(socket, pending)
        except Exception:
            # Never log exceptions from a peer. An unacknowledged check is replayed.
            pass
        if loop.time() - started >= 60:
            delay = 1
        print("Relay disconnected. Retrying.", flush=True)
        await asyncio.sleep(delay)
        delay = min(delay * 2, 60)


if __name__ == "__main__":
    try:
        asyncio.run(listen(*configuration()))
    except Exception:
        raise SystemExit("Listener startup failed.") from None
