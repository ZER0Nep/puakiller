"""Offline relay tests. No network connections, credentials or build jobs."""
import asyncio
import contextlib
import io
import os
import ssl
import stat
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from websockets.exceptions import RedirectHandshake, SecurityError

import listener as events


URL = "wss://worker.example.workers.dev/listen"
TOKEN = "a" * 48


class Listener(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.marker = self.enterContext(patch.object(events, "PENDING"))
        self.marker.lstat.side_effect = FileNotFoundError
        self.queue = events.Pending()

    def socket(self, *messages, first="ready"):
        socket = MagicMock()
        socket.recv = AsyncMock(return_value=first)
        socket.__aiter__.return_value = messages
        socket.send = AsyncMock()
        socket.close = AsyncMock()
        return socket

    def test_strict_configuration(self):
        self.enterContext(patch.dict(os.environ, RELAY_URL=URL, CREDENTIALS_DIRECTORY="/fixture"))
        reader = self.enterContext(patch("pathlib.Path.read_text", return_value=TOKEN + "\n"))
        self.assertEqual(events.configuration(), (URL, TOKEN))
        reader.return_value = TOKEN + "\r\nheader"
        with self.assertRaises(ValueError):
            events.configuration()
        reader.reset_mock()
        for bad in (URL[1:], URL.replace("wss:", "ws:"), URL + "?a=1", URL + "#",
                    URL.replace("worker.", "user@worker."), URL.replace(".dev/", ".dev.invalid/")):
            os.environ["RELAY_URL"] = bad
            with self.assertRaises(ValueError):
                events.configuration()
        reader.assert_not_called()

    async def test_redirect_never_gets_a_second_handshake(self):
        connection = events.DirectConnect(URL)
        protocol = MagicMock()
        protocol.handshake = AsyncMock(side_effect=RedirectHandshake(URL + "/other"))
        protocol.wait_closed = AsyncMock()
        connection._create_connection = AsyncMock(return_value=(None, protocol))
        with self.assertRaises(SecurityError):
            await connection
        connection._create_connection.assert_awaited_once()

    async def test_ping_and_repeated_checks(self):
        socket = self.socket("ping", "check", "check")
        timeline = []

        def created(**kwargs):
            timeline.append("created")
            self.marker.lstat.side_effect = None
            self.marker.lstat.return_value = MagicMock(st_mode=stat.S_IFREG, st_nlink=1)

        self.marker.touch.side_effect = created
        socket.send.side_effect = timeline.append
        await events.receive(socket, self.queue)
        self.assertEqual(timeline, ["pong", "created", "ack", "ack"])
        self.marker.touch.assert_called_once_with(mode=0o600, exist_ok=False)

    async def test_check_after_builder_consumes_flag_waits_but_is_not_dropped(self):
        sleep = self.enterContext(patch("asyncio.sleep", new_callable=AsyncMock))
        for _ in range(2):
            socket = self.socket("check")
            await events.receive(socket, self.queue)
            socket.send.assert_awaited_once_with("ack")
        self.assertEqual(self.marker.touch.call_count, 2)
        sleep.assert_awaited_once()
        self.assertLessEqual(sleep.await_args.args[0], events.MIN_INTERVAL)

    async def test_write_failure_or_unsafe_marker_prevents_ack(self):
        self.marker.touch.side_effect = PermissionError
        socket = self.socket("check")
        with self.assertRaises(PermissionError):
            await events.receive(socket, self.queue)
        self.marker.lstat.side_effect = None
        self.marker.lstat.return_value = MagicMock(st_mode=stat.S_IFLNK, st_nlink=1)
        with self.assertRaises(OSError):
            await events.receive(socket, self.queue)
        socket.send.assert_not_awaited()

    async def test_unknown_frames_and_out_of_order_checks_are_rejected(self):
        for socket in (self.socket(first="check"), self.socket(b"check"),
                       self.socket("ready"), self.socket("check now")):
            await events.receive(socket, self.queue)
            socket.close.assert_awaited_once_with(code=1002)
            socket.send.assert_not_awaited()
        self.marker.touch.assert_not_called()

    async def test_tls_auth_backoff_and_redaction(self):
        connect = self.enterContext(patch.object(events, "DirectConnect", side_effect=OSError(TOKEN)))
        sleep = self.enterContext(patch("asyncio.sleep", side_effect=[None] * 7 + [asyncio.CancelledError]))
        with self.assertRaises(asyncio.CancelledError):
            await events.listen(URL, TOKEN)
        options = connect.call_args.kwargs
        self.assertEqual(options["extra_headers"], {"Authorization": f"Bearer {TOKEN}"})
        self.assertTrue(options["ssl"].check_hostname)
        self.assertEqual(options["ssl"].verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual([c.args[0] for c in sleep.await_args_list], [1, 2, 4, 8, 16, 32, 60, 60])
        self.assertNotIn(TOKEN, self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
