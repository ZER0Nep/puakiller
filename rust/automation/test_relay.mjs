// Run locally with Node 24. No network or deployment credentials required.
import test from "node:test";
import assert from "node:assert/strict";
import {createHmac,randomUUID,timingSafeEqual} from "node:crypto";
import {DatabaseSync} from "node:sqlite";
import worker,{Events} from "./relay.mjs";

function setup() {
  const db = new DatabaseSync(":memory:");
  const sql = {exec(query,...args) {
    const rows = db.prepare(query).all(...args);
    return {one:()=>rows[0], toArray:()=>rows};
  }};
  let attachment;
  const messages = [];
  const ws = {readyState:1, send:s=>messages.push(s),
    serializeAttachment:o=>{attachment=o;},deserializeAttachment:()=>attachment};
  const relay = new Events({storage:{sql},getWebSockets:()=>[ws]});
  const env = {WEBHOOK_SECRET:randomUUID(), SOCKET_TOKEN:randomUUID(),
    EVENTS:{idFromName:()=>1,get:()=>({fetch:(url,opts)=>relay.fetch(new Request(url,opts))})}};
  const push = {repository:{id:1265912267,full_name:"TOTH-INC/puakiller"},
    ref:"refs/heads/main",after:"a".repeat(40)};
  const send = async (data,options={})=>{
    const body = JSON.stringify(data);
    const mac = createHmac("sha256",env.WEBHOOK_SECRET).update(body).digest("hex");
    const headers = {"Content-Type":"application/json","Content-Length":Buffer.byteLength(body),
      "X-Hub-Signature-256":"sha256="+mac,"X-GitHub-Delivery":randomUUID(),
      "X-GitHub-Event":"push",...options};
    return (await worker.fetch(new Request("https://example.org/hook",{method:"POST",body,headers}),env)).status;
  };
  return {env,ws,relay,messages,push,send};
}

test("wrong signatures, repositories, deleted refs and other branches never wake the builder",async()=>{
  const {send,push,messages}=setup();
  assert.equal(await send(push,{"X-Hub-Signature-256":""}),401);
  assert.equal(await send(push,{"X-Hub-Signature-256":"sha256="+"f".repeat(64)}),401);
  assert.equal(await send({...push,repository:{...push.repository,id:1}}),403);
  assert.equal(await send({...push,repository:{...push.repository,full_name:"wrong/puakiller"}}),403);
  assert.equal(await send({...push,ref:"refs/heads/test"}),204);
  assert.equal(await send({...push,deleted:true}),204);
  assert.equal(await send(push,{"Content-Length":"9000000"}),413);
  assert.deepEqual(messages,[]);
});

test("one visible check per signed payload and coalescing while a receipt is in flight",async()=>{
  const {send,push,messages,relay,ws}=setup();
  const id={"X-GitHub-Delivery":randomUUID()};
  assert.equal(await send(push,id),202);
  assert.equal(await send(push),204);
  const next={...push,after:"b".repeat(40)};
  assert.equal(await send(next,id),204);
  assert.equal(await send(next),202);
  assert.equal(await send({...push,after:"c".repeat(40)}),202);
  assert.deepEqual(messages,["check"]);
  relay.webSocketMessage(ws,"ack");
  relay.webSocketMessage(ws,"ack");
  relay.sendPending(ws);
  assert.deepEqual(messages,["check","check"]);
});

test("a missed signal waits until the next socket connection",async()=>{
  const {send,push,messages,relay,ws}=setup();
  ws.readyState=3;
  assert.equal(await send(push),202);
  assert.deepEqual(messages,[]);
  ws.readyState=1;
  relay.sendPending(ws);
  assert.deepEqual(messages,["check"]);
  relay.webSocketMessage(ws,"ack");
  assert.equal(await send({...push,hook_id:1},{"X-GitHub-Event":"ping"}),202);
  assert.deepEqual(messages,["check","ping"]);
});

test("reject unauthorized socket connections",async()=>{
  const {env}=setup();
  crypto.subtle.timingSafeEqual ??= timingSafeEqual;
  const status=async authorization=>(await worker.fetch(new Request("https://example.org/listen",
    {headers:{Authorization:authorization}}),env)).status;
  assert.equal(await status(""),401);
  assert.equal(await status("Bearer "+randomUUID()),401);
  assert.equal(await status("Bearer "+env.SOCKET_TOKEN),426);
});
