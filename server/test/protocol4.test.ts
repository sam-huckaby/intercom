import {test} from "node:test";
import assert from "node:assert/strict";
import {randomUUID} from "node:crypto";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import request from "supertest";
import {DatabaseSync} from "node:sqlite";
import {household,device,enroll,headers,v4headers,authenticate} from "./helpers.js";
import {openDatabase,setSetting} from "../src/database.js";
import {canonical,strictJson} from "../src/wire.js";
import {signPacket,nonce} from "../src/signing.js";
import {deliveryPolicy} from "../src/delivery.js";
import {sha256} from "../src/protocol.js";

test("canonical JSON vectors and duplicate-key/unicode rejection",()=>{
  assert.equal(canonical({z:1,a:[true,null,"x"],n:1e-7}),`{"a":[true,null,"x"],"n":1e-7,"z":1}`);
  assert.equal(canonical({"\u20ac":1,"\r":2,"1":3}),`{"\\r":2,"1":3,"€":1}`);
  for(const raw of ['{"a":1,"a":2}','{"a":1,"\\u0061":2}','{"x":{"a":1,"a":2}}','{"a":Infinity}','[1,]','{}{}','"\\ud800"']) assert.throws(()=>strictJson(raw));
  assert.deepEqual(strictJson('{"__proto__":1}'),JSON.parse('{"__proto__":1}'));
});
test("approval, single-use invitations, proof of possession and no legacy client routes",async t=>{
  const h=await household();t.after(h.close);
  const e=await enroll(h);
  await request(h.app).post("/api/v4/enroll").set(v4headers).send({...e.unsigned,signature:signPacket(e.key,"intercom-v4/enrollment",e.unsigned)}).expect(403);
  await h.admin.post(`/api/admin/devices/enrollments/${e.enrollment.enrollmentId}/approve`).set(headers).send({code:"xxxxxx"}).expect(400);
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM devices").get()!.n,0);
  for(const path of ["/api/devices/pair","/api/device/messages","/api/browser/rpc"]) await request(h.app).post(path).set(headers).send({}).expect(404);
  await request(h.app).get("/api/admin/devices").expect(401);
  await request(h.app).post("/api/v4/enroll").set(v4headers).send('{"invitationId":"x","invitationId":"y"}').expect(400);
});
test("signed sessions reject changed bodies, replays, wrong signing contexts and revoked keys",async t=>{
  const h=await household();t.after(h.close);const a=await device(h);
  const packet=a.packet("directory.list");
  await request(h.app).post("/api/v4/rpc").set(v4headers).send({...packet,operation:"device.disconnect"}).expect(401);
  await request(h.app).post("/api/v4/rpc").set(v4headers).send(packet).expect(200);
  await request(h.app).post("/api/v4/rpc").set(v4headers).send(packet).expect(401);
  const wrong=a.packet("directory.list");wrong.signature=signPacket(a.key,"intercom-v4/response",Object.fromEntries(Object.entries(wrong).filter(([k])=>k!=="signature")));
  await request(h.app).post("/api/v4/rpc").set(v4headers).send(wrong).expect(401);
  await h.admin.post(`/api/admin/devices/${a.id}/revoke`).set(headers).send({}).expect(200);
  await request(h.app).post("/api/v4/rpc").set(v4headers).send(a.packet("directory.list")).expect(401);
});
test("session and handshake expire without database writes or administrator interaction",async t=>{
  const h=await household();t.after(h.close);const a=await device(h);
  const now=Date.now;
  try {
    Date.now=()=>now()+900001;
    await request(h.app).post("/api/v4/rpc").set(v4headers).send(a.packet("directory.list")).expect(401);
  }finally{Date.now=now;}
  const fresh=await authenticate(h,a.id,a.key,a.invitation.gatewayPublicKey);
  assert.ok((await fresh.rpc("directory.list")).devices.length);
});
test("all devices receive pending messages; acknowledgments, optional opened receipts and cancellation",async t=>{
  const h=await household();t.after(h.close);const a=await device(h,"Sender"),b=await device(h,"Recipient");
  const id=randomUUID(),body={id,destination:{deviceId:b.id},text:"Dinner"};
  const sent=await a.rpc("message.send",body);
  assert.equal(sent.acceptance,"accepted");assert.equal(sent.delivery,"pending");
  assert.equal(sent.expiresAt-sent.acceptedAt,86400000);
  assert.equal((await a.rpc("message.send",body)).duplicate,true);
  assert.equal((await a.raw("message.send",{...body,text:"different"})).error.code,"MESSAGE_ID_CONFLICT");
  const inbox=await b.rpc("inbox.list");assert.equal(inbox.items[0].text,"Dinner");
  const ref={id,sourceId:a.id};
  assert.equal((await b.raw("message.acknowledge",{...ref,status:"opened"})).ok,false);
  await b.rpc("device.preferences",{openedReceipts:false});
  await b.rpc("message.acknowledge",{...ref,status:"delivered"});
  await b.rpc("message.acknowledge",{...ref,status:"opened"});
  assert.equal((await a.rpc("message.status",ref)).delivery,"delivered");
  await b.rpc("device.preferences",{openedReceipts:true});
  await b.rpc("message.acknowledge",{...ref,status:"opened"});
  assert.equal((await a.rpc("message.status",ref)).delivery,"opened");
});
test("LAN inbox attachment metadata is complete and signable before acknowledgment",async t=>{
  const h=await household();t.after(h.close);const a=await device(h,"Sender"),b=await device(h,"Recipient");
  const data=Buffer.alloc(100000,7),id=randomUUID();
  await a.rpc("message.send",{id,destination:{deviceId:b.id},text:"Attachment",
    attachment:{mime:"image/png",size:data.length,sha256:sha256(data),base64:data.toString("base64url")}});
  const inbox=await b.rpc("inbox.list");
  assert.deepEqual(inbox.items[0].attachment,{mime:"image/png",size:data.length,sha256:sha256(data)});
  assert.equal((await a.rpc("message.status",{id,sourceId:a.id})).delivery,"pending");
});
test("sender and administrator cancel pending delivery without removing archives; late ACK wins",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  const id=randomUUID(),ref={id,sourceId:a.id};
  await a.rpc("message.send",{id,destination:{deviceId:b.id},text:"Archived"});
  assert.equal((await b.raw("message.cancel",ref)).ok,false);
  await h.admin.post("/api/admin/messages/cancel").set(headers).send(ref).expect(200);
  assert.equal((await b.rpc("inbox.list")).items.length,0);
  assert.equal((await b.raw("message.get",ref)).error.code,"DELIVERY_STOPPED");
  await b.rpc("message.acknowledge",{...ref,status:"delivered"});
  assert.equal((await a.rpc("message.status",ref)).delivery,"delivered");
  assert.equal(h.db.prepare("SELECT text FROM messages").get()!.text,"Archived");
});
test("expiration stops retrieval, preserves archive and accepts a late delivery acknowledgment",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  const id=randomUUID(),ref={id,sourceId:a.id};
  await a.rpc("message.send",{id,destination:{deviceId:b.id},text:"Old"});
  h.db.prepare("UPDATE messages SET expires_at=?").run(Date.now()-1);
  assert.equal((await b.rpc("inbox.list")).items.length,0);
  const status=await a.rpc("message.status",ref);
  assert.equal(status.delivery,"expired");assert.equal(status.label,"Delivery unconfirmed");assert.equal(status.attemptsStopped,true);
  await b.rpc("message.acknowledge",{...ref,status:"delivered"});
  assert.equal((await a.rpc("message.status",ref)).delivery,"delivered");
});
test("source-scoped IDs, permissions, authenticated source and recipient-only retrieval",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h),c=await device(h);
  const id=randomUUID();
  for(const sender of [a,c]) await sender.rpc("message.send",{id,destination:{deviceId:b.id},text:"Scoped"});
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM messages").get()!.n,2);
  assert.equal((await c.raw("message.get",{id,sourceId:a.id})).ok,false);
  assert.equal((await a.raw("message.send",{id:randomUUID(),sourceId:c.id,destination:{deviceId:b.id},text:"Forge"})).ok,false);
  await h.admin.put("/api/admin/permissions").set(headers).send({sourceId:a.id,destinationId:b.id,allowed:false}).expect(200);
  assert.equal((await b.rpc("inbox.list")).items.length,1);
  const rejected=randomUUID();
  assert.equal((await a.raw("message.send",{id:rejected,destination:{deviceId:b.id},text:"Rejected but archived"})).error.acceptance,"rejected");
  assert.equal(h.db.prepare("SELECT text FROM messages WHERE source_id=? AND id=?").get(a.id,rejected)!.text,"Rejected but archived");
  assert.equal((await b.raw("message.get",{id:rejected,sourceId:a.id})).ok,false);
  assert.equal((await b.rpc("inbox.list")).items.length,1);
});
test("configurable attachment limits, digest checking and bounded download chunks",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  const data=Buffer.alloc(60000,7),attachment={mime:"image/png",base64:data.toString("base64url"),size:data.length,sha256:sha256(data)};
  const id=randomUUID(),body={id,destination:{deviceId:b.id},text:"",attachment};
  setSetting(h.db,"delivery_policy",JSON.stringify({...deliveryPolicy(h.db),attachmentBytes:100}));
  assert.equal((await a.raw("message.send",body)).error.code,"ATTACHMENT_TOO_LARGE");
  setSetting(h.db,"delivery_policy",JSON.stringify({...deliveryPolicy(h.db),attachmentBytes:100000}));
  assert.equal((await a.raw("message.send",{...body,attachment:{...attachment,sha256:"0".repeat(64)}})).error.code,"ATTACHMENT_DIGEST_OR_SIZE_MISMATCH");
  await a.rpc("message.send",body);
  const first=await b.rpc("attachment.get",{id,sourceId:a.id,offset:0});
  const second=await b.rpc("attachment.get",{id,sourceId:a.id,offset:49152});
  assert.equal(Buffer.from(first.data,"base64url").length,49152);
  assert.deepEqual(Buffer.concat([Buffer.from(first.data,"base64url"),Buffer.from(second.data,"base64url")]),data);
});
test("full storage rejects new messages, purge reclaims payload space but preserves deduplication",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  setSetting(h.db,"delivery_policy",JSON.stringify({...deliveryPolicy(h.db),archiveBytes:1024}));
  const id=randomUUID(),body={id,destination:{deviceId:b.id},text:"x".repeat(1000)};
  await a.rpc("message.send",body);
  assert.equal((await a.raw("message.send",{...body,id:randomUUID()})).error.code,"STORAGE_FULL");
  const seq=h.db.prepare("SELECT seq FROM messages").get()!.seq;
  await h.admin.post("/api/admin/storage/purge").set(headers).send({confirm:true,archive:"local",seq}).expect(200);
  assert.equal((await a.rpc("message.send",body)).duplicate,true);
  assert.equal((await b.rpc("inbox.list")).items.length,0);
  await a.rpc("message.send",{...body,id:randomUUID()});
});
test("audit failure rolls back acceptance and acknowledgments",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h),id=randomUUID();
  h.db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit WHEN NEW.action='message.accepted' BEGIN SELECT RAISE(ABORT,'disk full'); END");
  assert.equal((await a.raw("message.send",{id,destination:{deviceId:b.id},text:"Must rollback"})).error.acceptance,"unconfirmed");
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM messages").get()!.n,0);
  h.db.exec("DROP TRIGGER fail_audit");
  await a.rpc("message.send",{id,destination:{deviceId:b.id},text:"Retry"});
  h.db.exec("CREATE TRIGGER fail_ack BEFORE INSERT ON audit WHEN NEW.action='message.delivered' BEGIN SELECT RAISE(ABORT,'disk full'); END");
  assert.equal((await b.raw("message.acknowledge",{id,sourceId:a.id,status:"delivered"})).ok,false);
  assert.equal(h.db.prepare("SELECT delivered_at FROM messages").get()!.delivered_at,null);
});
test("revocation cancels pending delivery; new devices cannot inherit identity or history",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  const id=randomUUID();await a.rpc("message.send",{id,destination:{deviceId:b.id},text:"Lost phone"});
  await h.admin.post(`/api/admin/devices/${b.id}/revoke`).set(headers).send({}).expect(200);
  const replacement=await device(h);
  assert.notEqual(replacement.id,b.id);assert.equal((await replacement.rpc("inbox.list")).items.length,0);
  assert.equal((await replacement.raw("message.get",{id,sourceId:a.id})).ok,false);
  assert.ok(h.db.prepare("SELECT canceled_at FROM messages").get()!.canceled_at);
});
test("LAN-test enrollment is opt-in and cannot address remote destinations",async t=>{
  const h=await household(":memory:",true);t.after(h.close);const a=await device(h,"Browser","lan-test");
  assert.deepEqual((await a.rpc("directory.list")).remoteDevices,[]);
  assert.equal((await a.raw("message.send",{id:randomUUID(),destination:{deviceId:randomUUID(),peerId:randomUUID()},text:"Must not relay"})).error.code,"LOCAL_ONLY_DEVICE");
  const other=await household();t.after(other.close);
  await other.admin.post("/api/admin/devices/invitations").set(headers).send({scope:"lan-test"}).expect(403);
});
test("opaque change cursors are scoped, tamper-resistant and explicitly expire",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  await a.rpc("message.send",{id:randomUUID(),destination:{deviceId:b.id},text:"Changes"});
  const page=await a.rpc("changes.list",{limit:1});assert.ok(page.cursor);
  assert.equal((await b.raw("changes.list",{cursor:page.cursor})).error.code,"RESYNC_REQUIRED");
  assert.equal((await a.raw("changes.list",{cursor:page.cursor+"x"})).error.code,"RESYNC_REQUIRED");
});
test("foreground change waits wake on commit, with no idle database writes",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  const {cursor}=await b.rpc("changes.list",{reset:true});
  const before=h.db.prepare("SELECT total_changes() AS n").get()!.n;
  const pending=b.rpc("changes.list",{cursor,waitMs:2000});
  await new Promise(resolve=>setTimeout(resolve,30));
  assert.equal(h.db.prepare("SELECT total_changes() AS n").get()!.n,before);
  await a.rpc("message.send",{id:randomUUID(),destination:{deviceId:b.id},text:"Wake a foreground wait"});
  assert.ok((await pending).items.length);
});
test("inbox pagination crosses 100 entries without gaps, including after change-log compaction",async t=>{
  const h=await household();t.after(h.close);const a=await device(h),b=await device(h);
  for(let i=0;i<105;i++) await h.app.locals.devices.send(a.id,{id:randomUUID(),destination:{deviceId:b.id},text:String(i)});
  let cursor:string|undefined;const ids=new Set<string>();
  for(let i=0;i<3;i++) {
    const page=await b.rpc("inbox.list",{...(cursor ? {cursor}:{}),limit:50});
    for(const m of page.items)ids.add(m.id);
    cursor=page.cursor;
  }
  assert.equal(ids.size,105);
  h.db.exec("DELETE FROM changes WHERE seq<100");
  assert.equal((await b.rpc("inbox.list",{limit:100})).items.length,100);
  assert.equal((await b.raw("changes.list",{})).error.code,"RESYNC_REQUIRED");
});
test("fresh schema persists archives and refuses older development databases without migration",async()=>{
  const root=await mkdtemp(join(tmpdir(),"intercom-v4-"));
  try {
    const path=join(root,"gateway.sqlite"),h=await household(path),a=await device(h),b=await device(h);
    await a.rpc("message.send",{id:randomUUID(),destination:{deviceId:b.id},text:"Persistent"});
    await h.close();
    const db=openDatabase(path);assert.equal(db.prepare("SELECT text FROM messages").get()!.text,"Persistent");db.close();
    const old=join(root,"old.sqlite"),legacy=new DatabaseSync(old);
    legacy.exec("CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT); PRAGMA user_version=1;");legacy.close();
    assert.throws(()=>openDatabase(old),/fresh database path/);
  }finally{await rm(root,{recursive:true,force:true});}
});
