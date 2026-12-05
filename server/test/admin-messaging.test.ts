import test from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import {randomUUID} from "node:crypto";
import {household,device,headers,v4headers} from "./helpers.js";
import {createApp} from "../src/app.js";

test("admin display name is stable, authenticated, Unicode-safe and survives app recreation",async()=>{
  const h=await household();
  try {
    await request(h.app).get("/api/admin/messaging/profile").expect(401);
    await request(h.app).post("/api/admin/messaging/send").set(headers).send({}).expect(401);
    await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"  "}).expect(400);
    const p=(await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"Mom & Dad 💚"}).expect(200)).body;
    const renamed=(await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"Family"}).expect(200)).body;
    assert.equal(renamed.id,p.id);
    const app=createApp(h.db,{setupToken:"setup",federation:h.federation});
    const admin=request.agent(app);
    await admin.post("/api/admin/login").set(headers).send({password:"household-password"}).expect(200);
    assert.deepEqual((await admin.get("/api/admin/messaging/profile").expect(200)).body,renamed);
    await h.admin.post(`/api/admin/devices/${p.id}/revoke`).set(headers).send({}).expect(400);
    await request(h.app).post("/api/v4/session/challenge").set(v4headers).send({deviceId:p.id,challenge:"A".repeat(43)}).expect(401);
  } finally {await h.close();}
});

test("admin sends and receives normal archived text with receipts and idempotent retries",async()=>{
  const h=await household();
  try {
    const d=await device(h,"Kitchen");
    const p=(await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"Mom & Dad"}).expect(200)).body;
    const directory=await d.rpc("directory.list");
    assert.equal(directory.devices.find((x:any)=>x.id===p.id).name,"Mom & Dad");
    assert.equal(directory.devices.find((x:any)=>x.id===p.id).canSend,true);
    const packet={id:randomUUID(),destinationId:d.id,text:"Dinner is ready"};
    await h.admin.post("/api/admin/messaging/send").set(headers).send(packet).expect(200);
    const retry=await h.admin.post("/api/admin/messaging/send").set(headers).send(packet).expect(200);
    assert.equal(retry.body.duplicate,true);
    await h.admin.post("/api/admin/messaging/send").set(headers).send({...packet,text:"Different"}).expect(409);
    const inbox=await d.rpc("inbox.list");
    assert.equal(inbox.items.length,1);assert.equal(inbox.items[0].text,packet.text);
    await d.rpc("message.acknowledge",{id:packet.id,sourceId:p.id,status:"delivered"});
    await d.rpc("message.acknowledge",{id:packet.id,sourceId:p.id,status:"opened"});
    const reply={id:randomUUID(),destination:{deviceId:p.id},text:"On our way"};
    await d.rpc("message.send",reply);
    const rows=(await h.admin.get("/api/admin/messaging/messages").expect(200)).body;
    assert.equal(rows.length,2);assert.ok(rows[0].opened_at);
    assert.equal(rows[1].text,reply.text);assert.equal(rows[1].opened_at,null);
    await h.admin.post("/api/admin/messaging/acknowledge").set(headers).send({id:reply.id,sourceId:d.id}).expect(200);
    assert.equal((await d.rpc("message.status",{id:reply.id,sourceId:d.id})).delivery,"opened");
    await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"Parents"}).expect(200);
    assert.equal((await d.rpc("directory.list")).devices.find((x:any)=>x.id===p.id).name,"Parents");
    assert.equal((await h.admin.get("/api/admin/messaging/messages")).body.length,2);
    await h.admin.post(`/api/admin/devices/${d.id}/revoke`).set(headers).send({}).expect(200);
    await h.admin.post("/api/admin/messaging/send").set(headers).send({...packet,id:randomUUID()}).expect(404);
  } finally {await h.close();}
});

test("admin capability does not weaken other device permissions or acknowledge unrelated messages",async()=>{
  const h=await household();
  try {
    const a=await device(h,"A"),b=await device(h,"B");
    const p=(await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"Parents"})).body;
    await h.admin.put("/api/admin/permissions").set(headers).send({sourceId:a.id,destinationId:b.id,allowed:false}).expect(200);
    assert.equal((await a.raw("message.send",{id:randomUUID(),destination:{deviceId:b.id},text:"Blocked"})).ok,false);
    const id=randomUUID();
    await b.rpc("message.send",{id,destination:{deviceId:a.id},text:"Not for admin"});
    await h.admin.post("/api/admin/messaging/acknowledge").set(headers).send({id,sourceId:b.id}).expect(410);
    await h.admin.put("/api/admin/permissions").set(headers).send({sourceId:a.id,destinationId:p.id,allowed:false}).expect(400);
    await h.admin.post("/api/admin/messaging/send").set(headers).send({id:randomUUID(),destinationId:a.id,text:"",sourceId:b.id}).expect(400);
    assert.equal((await a.raw("message.send",{id:randomUUID(),destination:{deviceId:p.id,peerId:randomUUID()},text:"No federation"})).ok,false);
  } finally {await h.close();}
});

test("phone-scoped local endpoints can converse with admin without opening ordinary phone permissions",async()=>{
  const h=await household();
  try {
    const phone=await device(h,"Phone"),other=await device(h,"Tablet");
    // Exercise the home-gateway operations also used by relay phone dispatch.
    h.db.prepare("UPDATE devices SET scope='phone' WHERE id=?").run(phone.id);
    const p=(await h.admin.put("/api/admin/messaging/profile").set(headers).send({name:"Parents"})).body;
    const directory=await phone.rpc("directory.list");
    assert.ok(directory.devices.some((d:any)=>d.id===p.id && d.canSend));
    assert.ok(!directory.devices.some((d:any)=>d.id===other.id));
    const id=randomUUID();
    await h.admin.post("/api/admin/messaging/send").set(headers).send({id,destinationId:phone.id,text:"Home gateway hello"}).expect(200);
    assert.equal((await phone.rpc("inbox.list")).items[0].id,id);
    const reply=randomUUID();
    await phone.rpc("message.send",{id:reply,destination:{deviceId:p.id},text:"Phone reply"});
    h.db.prepare("UPDATE messages SET expires_at=? WHERE id=?").run(Date.now()-1,reply);
    await h.admin.post("/api/admin/messaging/acknowledge").set(headers).send({id:reply,sourceId:phone.id}).expect(410);
  } finally {await h.close();}
});
