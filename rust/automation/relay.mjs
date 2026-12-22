// Only a fixed notification crosses the socket. The builder reads GitHub directly.
const utf8 = new TextEncoder();
const repo = "TOTH-INC/puakiller";
const maxPayload = 5_000_000;
const empty = status => new Response(null, {status, headers: {"Cache-Control":"no-store"}});

async function authenticate(req, env) {
  const signature = req.headers.get("X-Hub-Signature-256") || "";
  const id = req.headers.get("X-GitHub-Delivery") || "";
  const event = req.headers.get("X-GitHub-Event");
  if (!env.WEBHOOK_SECRET || !/^sha256=[0-9a-f]{64}$/.test(signature) ||
      !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(id)) return empty(401);
  if (req.headers.get("Content-Type")?.split(";")[0] !== "application/json") return empty(415);
  const size = Number(req.headers.get("Content-Length"));
  if (!Number.isSafeInteger(size) || size <= 0 || size > maxPayload) return empty(413);
  const bytes = await req.arrayBuffer();
  if (bytes.byteLength !== size) return empty(400);
  const key = await crypto.subtle.importKey("raw", utf8.encode(env.WEBHOOK_SECRET),
    {name:"HMAC",hash:"SHA-256"}, false, ["verify"]);
  const mac = Uint8Array.from(signature.slice(7).match(/../g), pair => parseInt(pair,16));
  if (!await crypto.subtle.verify("HMAC", key, mac, bytes)) return empty(401);
  let body;
  try { body = JSON.parse(new TextDecoder().decode(bytes)); } catch { return empty(400); }
  if (body?.repository?.id !== 1265912267 || body.repository.full_name !== repo) return empty(403);
  if (event === "ping" && Number.isSafeInteger(body.hook_id)) return {kind:"ping"};
  if (event !== "push" || body.ref !== "refs/heads/main" || body.deleted ||
      !/^[0-9a-f]{40}$/.test(body.after) || /^0+$/.test(body.after)) return empty(204);
  // Bind deduplication to the signed content too, since the ID header isn't signed.
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return {kind:"check", id, hash:Array.from(hash,b => b.toString(16).padStart(2,"0")).join("")};
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.protocol !== "https:" || url.search) return empty(404);
    const relay = () => env.EVENTS.get(env.EVENTS.idFromName("library"));
    if (url.pathname === "/listen" && req.method === "GET") {
      const provided = utf8.encode(req.headers.get("Authorization") || "");
      const expected = utf8.encode("Bearer " + env.SOCKET_TOKEN);
      if (!env.SOCKET_TOKEN || provided.length !== expected.length ||
          !crypto.subtle.timingSafeEqual(provided, expected)) return empty(401);
      if (req.headers.get("Upgrade")?.toLowerCase() !== "websocket") return empty(426);
      // Do not forward the credential into storage or the socket attachment.
      return relay().fetch("https://internal/listen", {headers:{Upgrade:"websocket"}});
    }
    if (url.pathname !== "/hook" || req.method !== "POST") return empty(404);
    const notice = await authenticate(req,env);
    if (notice instanceof Response) return notice;
    return relay().fetch("https://internal/notify", {method:"POST",body:JSON.stringify(notice)});
  }
};

export class Events {
  constructor(ctx) {
    this.ctx = ctx;
    this.sql = ctx.storage.sql;
    this.sql.exec("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, hash TEXT UNIQUE, pending INTEGER)");
  }
  sendPending(ws) {
    if (ws.deserializeAttachment()?.seq) return;
    const row = this.sql.exec("SELECT MAX(seq) AS seq FROM events WHERE pending=1").one();
    if (row.seq) {
      ws.serializeAttachment({seq:row.seq});
      ws.send("check");
    }
  }
  async fetch(req) {
    if (new URL(req.url).pathname === "/listen") {
      const [peer,ws] = Object.values(new WebSocketPair());
      for (const old of this.ctx.getWebSockets()) old.close(1000,"Reconnected");
      this.ctx.acceptWebSocket(ws);
      ws.send("ready");
      this.sendPending(ws);
      return new Response(null,{status:101,webSocket:peer});
    }
    const event = await req.json();
    if (event.kind === "check") {
      const result = this.sql.exec("INSERT OR IGNORE INTO events(id,hash,pending) VALUES(?,?,1) RETURNING seq",event.id,event.hash);
      if (result.toArray().length === 0) return empty(204);
      this.sql.exec("DELETE FROM events WHERE seq <= (SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET 256)");
    }
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState !== 1) continue;
      if (event.kind === "ping") ws.send("ping");
      else this.sendPending(ws);
    }
    return empty(202);
  }
  webSocketMessage(ws, message) {
    if (message === "pong") return;
    const seq = ws.deserializeAttachment()?.seq;
    if (message !== "ack" || !seq) return ws.close(1008,"Invalid receipt");
    this.sql.exec("UPDATE events SET pending=0 WHERE pending=1 AND seq<=?",seq);
    ws.serializeAttachment(null);
    this.sendPending(ws);
  }
  webSocketClose(ws) { if (ws.readyState < 2) ws.close(1000); }
  webSocketError(ws) { if (ws.readyState < 2) ws.close(1011); }
}
