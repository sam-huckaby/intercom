import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {unstable_dev,type Unstable_DevWorker} from "wrangler";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import request from "supertest";
import {household,device,headers,v4headers,caps,type Household} from "./helpers.js";
import {createIdentity,signDual,type Identity} from "../src/live/crypto.js";
import {LiveConnection,post} from "../src/live/connection.js";
import {SecureEndpoint} from "../src/live/session.js";
import {canonical} from "../src/wire.js";
import {nonce,signingKey,signPacket} from "../src/signing.js";
import {deliveryPolicy} from "../src/delivery.js";
import {sha256} from "../src/protocol.js";

let worker:Unstable_DevWorker,origin:string,temporary:string;
before(async()=>{
  process.env.WRANGLER_SEND_METRICS="false";
  temporary=await mkdtemp(join(tmpdir(),"intercom-v4-relay-"));
  worker=await unstable_dev("relay/src/index.ts",{config:"relay/wrangler.jsonc",port:0,local:true,persist:false,persistTo:temporary,logLevel:"error",
    vars:{ENROLLMENT_CODE:"test-private-enrollment-code"},experimental:{disableExperimentalWarning:true,watch:false,disableDevRegistry:true}});
  origin=`http://127.0.0.1:${worker.port}`;
});
after(async()=>{await worker?.stop();if(temporary)await rm(temporary,{recursive:true,force:true});});
async function member(h:Household,relayOrigin=origin) {
  const r=await h.admin.post("/api/admin/federation/memberships").set(headers).send({origin:relayOrigin,label:"Friends",name:"Home",alias:"home-"+randomUUID().slice(0,8),enrollmentCode:"test-private-enrollment-code"}).expect(201);
  return r.body.id as string;
}
async function connectedHomes() {
  const a=await household(),b=await household(),ad=await device(a),bd=await device(b);
  const am=await member(a),bm=await member(b);
  const invitation=(await a.admin.post("/api/admin/federation/invitations").set(headers).send({membershipId:am}).expect(201)).body.code;
  const response=(await b.admin.post("/api/admin/federation/accept").set(headers).send({membershipId:bm,code:invitation}).expect(200)).body.response;
  await a.admin.post("/api/admin/federation/accept").set(headers).send({membershipId:am,code:response}).expect(200);
  const ap=a.db.prepare("SELECT id FROM group_peers").get()!.id as string,bp=b.db.prepare("SELECT id FROM group_peers").get()!.id as string;
  for(const [h,peerId,local] of [[a,ap,ad],[b,bp,bd]] as const) await h.admin.put("/api/admin/federation/sharing").set(headers).send({peerId,deviceIds:[local.id]}).expect(200);
  await a.federation.sync();await b.federation.sync();
  const aa=a.federation.alias(am,ad.id).public_id,ba=b.federation.alias(bm,bd.id).public_id;
  for(const [h,peerId,local,remoteId] of [[a,ap,ad,ba],[b,bp,bd,aa]] as const) await h.admin.put("/api/admin/federation/routes").set(headers).send({peerId,localId:local.id,remoteId,send:true,receive:true}).expect(200);
  return {a,b,ad,bd,am,bm,ap,bp,aa,ba,close:async()=>{await a.close();await b.close();}};
}
test("protocol 4 live handoff archives at both homes; receipt reconciliation and scoped cancellation",async t=>{
  const h=await connectedHomes();t.after(h.close);
  const {a,b,ad,bd,ap,bp,aa,ba}=h,id=randomUUID();
  const body={id,destination:{peerId:ap,deviceId:ba},text:"Encrypted cross-household"};
  const result=await ad.rpc("message.send",body);assert.equal(result.acceptance,"accepted");
  assert.equal(a.db.prepare("SELECT count(*) AS n FROM network_messages").get()!.n,1);
  assert.equal(b.db.prepare("SELECT count(*) AS n FROM network_messages").get()!.n,1);
  assert.equal((await bd.rpc("inbox.list")).items[0].text,body.text);
  await bd.rpc("message.acknowledge",{id,sourceId:aa,peerId:bp,status:"delivered"});
  await bd.rpc("message.acknowledge",{id,sourceId:aa,peerId:bp,status:"opened"});
  assert.equal((await ad.rpc("message.status",{id,sourceId:ad.id,peerId:ap})).delivery,"opened");
  // External aliases are not local identities, even when their UUIDs collide.
  for(const [home,alias] of [[a,ba],[b,aa]] as const) home.db.prepare("INSERT INTO devices(id,name,public_key,capabilities,created_at) VALUES (?,?,?,?,?)")
    .run(alias,"Namespace collision fixture",signingKey().publicKey,JSON.stringify(caps),Date.now());
  await assert.rejects(a.app.locals.devices.rpc(ba,"message.get",{id,sourceId:ad.id,peerId:ap}),/MESSAGE_NOT_FOUND/);
  await assert.rejects(b.app.locals.devices.rpc(aa,"message.get",{id,sourceId:aa,peerId:bp}),/MESSAGE_NOT_FOUND/);
  const second=randomUUID();await ad.rpc("message.send",{...body,id:second});
  assert.equal((await ad.rpc("message.cancel",{id:second,sourceId:ad.id,peerId:ap})).cancellation,"confirmed");
  assert.equal((await bd.rpc("inbox.list")).items.length,0);
});
test("offline household fails promptly, no replay queue; cancellation uncertainty does not claim success",async t=>{
  const h=await connectedHomes();t.after(h.close);const {a,b,ad,ap,ba}=h;
  const existing=randomUUID();await ad.rpc("message.send",{id:existing,destination:{peerId:ap,deviceId:ba},text:"Pending"});
  await b.federation.stop();await new Promise(resolve=>setTimeout(resolve,40));
  const id=randomUUID(),start=Date.now(),body={id,destination:{peerId:ap,deviceId:ba},text:"Explicit retry"};
  const failed=await ad.raw("message.send",body);assert.equal(failed.ok,false);assert.ok(Date.now()-start<2000);
  assert.equal((await ad.rpc("message.cancel",{id:existing,sourceId:ad.id,peerId:ap})).cancellation,"unconfirmed");
  await b.federation.start();await b.federation.sync();
  assert.equal(b.db.prepare("SELECT count(*) AS n FROM network_messages WHERE id=?").get(id)!.n,0);
  await ad.rpc("message.send",body);
  assert.equal(b.db.prepare("SELECT count(*) AS n FROM network_messages WHERE id=?").get(id)!.n,1);
});
test("receiving household deadline and smaller attachment limit govern remote acceptance",async t=>{
  const h=await connectedHomes();t.after(h.close);const {a,b,ad,ap,ba}=h;
  await b.admin.put("/api/admin/delivery-policy").set(headers).send({...deliveryPolicy(b.db),deliveryHours:48,attachmentBytes:100}).expect(200);
  const data=Buffer.alloc(101,5),body={id:randomUUID(),destination:{peerId:ap,deviceId:ba},text:"",attachment:{mime:"image/png",size:data.length,sha256:sha256(data),base64:data.toString("base64url")}};
  assert.equal((await ad.raw("message.send",body)).error.code,"ATTACHMENT_TOO_LARGE");
  const result=await ad.rpc("message.send",{id:randomUUID(),destination:body.destination,text:"48-hour policy"});
  assert.equal(result.expiresAt-result.acceptedAt,48*3600000);
});
test("destination archival failure cannot report acceptance; explicit same-ID retry is duplicate-safe",async t=>{
  const h=await connectedHomes();t.after(h.close);const {a,b,ad,ap,ba}=h;
  b.db.exec("CREATE TRIGGER fail_archive BEFORE INSERT ON audit WHEN NEW.action='remote_message.archived' BEGIN SELECT RAISE(ABORT,'disk failure'); END");
  const id=randomUUID(),body={id,destination:{peerId:ap,deviceId:ba},text:"Must archive"};
  assert.equal((await ad.raw("message.send",body)).error.acceptance,"unconfirmed");
  assert.equal(b.db.prepare("SELECT count(*) AS n FROM network_messages").get()!.n,0);
  b.db.exec("DROP TRIGGER fail_archive");await ad.rpc("message.send",body);await ad.rpc("message.send",body);
  assert.equal(b.db.prepare("SELECT count(*) AS n FROM network_messages").get()!.n,1);
});
test("sleeping phone retains messages at its approved home and retrieves them over encrypted relay",async t=>{
  const h=await household();t.after(h.close);
  const sender=await device(h),hidden=await device(h,"Not shared with phone"),membershipId=await member(h),identity=await createIdentity("Phone household identity"),key=signingKey();
  const invitation=(await h.admin.post("/api/admin/devices/invitations").set(headers).send({scope:"phone",membershipId}).expect(201)).body;
  const proofBody={invitationId:invitation.invitationId,secret:invitation.secret,name:"Phone",publicKey:key.publicKey,capabilities:caps,clientNonce:nonce(),relayCard:identity.card};
  const unsigned={...proofBody,relayProof:await signDual(identity,canonical(["intercom-v4/enrollment-relay",proofBody]))};
  const enrollment=(await request(h.app).post("/api/v4/enroll").set(v4headers).send({...unsigned,signature:signPacket(key,"intercom-v4/enrollment",unsigned)}).expect(202)).body;
  const phoneId=(await h.admin.post(`/api/admin/devices/enrollments/${enrollment.enrollmentId}/approve`).set(headers).send({code:enrollment.code,deviceIds:[sender.id]}).expect(200)).body.deviceId;
  assert.ok((await sender.rpc("directory.list")).devices.some((d:{id:string})=>d.id===phoneId));
  assert.ok(!(await hidden.rpc("directory.list")).devices.some((d:{id:string})=>d.id===phoneId));
  assert.equal((await hidden.raw("message.send",{id:randomUUID(),destination:{deviceId:phoneId},text:"Not authorized"})).error.acceptance,"rejected");
  const messageId=randomUUID();await sender.rpc("message.send",{id:messageId,destination:{deviceId:phoneId},text:"Waiting while phone sleeps"});
  assert.equal(h.db.prepare("SELECT delivered_at FROM messages").get()!.delivered_at,null);
  const home=JSON.parse(h.federation.member(membershipId).identity) as Identity;
  let connection:LiveConnection;
  const endpoint=new SecureEndpoint(identity.card.id,identity,async id=>id===home.card.id ? home.card : undefined,
    (target,frame)=>connection.emit(target,frame),async()=>{throw new Error("Phone never accepts unsolicited content");});
  connection=new LiveConnection(origin,identity,endpoint);t.after(()=>connection.close());
  await connection.connect();
  const call=async(operation:string,body:Record<string,unknown>={})=>
    endpoint.request(home.card.id,{protocol:4,requestId:randomUUID(),operation,body}) as Promise<{ok:boolean;result:any;error?:{code:string}}>;
  const inbox=await call("inbox.list");assert.equal(inbox.result.items[0].text,"Waiting while phone sleeps");
  await call("message.acknowledge",{id:messageId,sourceId:sender.id,status:"delivered"});
  assert.equal((await sender.rpc("message.status",{id:messageId,sourceId:sender.id})).delivery,"delivered");
  assert.deepEqual((await call("directory.list")).result.remoteDevices,[]);
  assert.ok(!(await call("directory.list")).result.devices.some((d:{id:string})=>d.id===hidden.id));
  assert.equal((await call("message.send",{id:randomUUID(),destination:{peerId:randomUUID(),deviceId:randomUUID()},text:"No bridging"})).error?.code,"LOCAL_ONLY_DEVICE");
  await h.admin.post(`/api/admin/devices/${phoneId}/revoke`).set(headers).send({}).expect(200);
  await assert.rejects(call("inbox.list"));
});
test("remote invitation sponsors a phone without revealing household enrollment credentials",async t=>{
  const h=await household();t.after(h.close);const membershipId=await member(h),identity=await createIdentity("Remote phone"),key=signingKey();
  const invitation=(await h.admin.post("/api/admin/devices/invitations").set(headers).send({scope:"phone",membershipId}).expect(201)).body;
  const grant=invitation.relay.grant,{signature:_,...unsignedGrant}=grant,time=Date.now(),n=randomUUID();
  await post(origin,"/v4/phone/enroll",{card:identity.card,grant,time,nonce:n,
    signature:await signDual(identity,canonical(["intercom-v4/phone-enroll",origin,identity.card,unsignedGrant,time,n]))});
  const home=JSON.parse(h.federation.member(membershipId).identity) as Identity;
  let connection:LiveConnection;
  const endpoint=new SecureEndpoint(identity.card.id,identity,async id=>id===home.card.id ? home.card : undefined,
    (target,frame)=>connection.emit(target,frame),async()=>({}));
  connection=new LiveConnection(origin,identity,endpoint);t.after(()=>connection.close());await connection.connect();
  await assert.rejects(endpoint.request(home.card.id,{protocol:4,requestId:randomUUID(),operation:"inbox.list",body:{}}));
  const proofBody={invitationId:invitation.invitationId,secret:invitation.secret,name:"Remote phone",publicKey:key.publicKey,capabilities:caps,clientNonce:nonce(),relayCard:identity.card};
  const unsigned={...proofBody,relayProof:await signDual(identity,canonical(["intercom-v4/enrollment-relay",proofBody]))};
  const result=await endpoint.request(home.card.id,{op:"device.enroll",body:{...unsigned,signature:signPacket(key,"intercom-v4/enrollment",unsigned)}}) as any;
  assert.ok(result.enrollmentId);assert.equal(h.db.prepare("SELECT count(*) AS n FROM devices").get()!.n,0);
  await h.admin.post(`/api/admin/devices/enrollments/${result.enrollmentId}/approve`).set(headers).send({code:result.code}).expect(200);
  const directory=await endpoint.request(home.card.id,{protocol:4,requestId:randomUUID(),operation:"directory.list",body:{}}) as any;
  assert.ok(directory.result.devices.length);
});
test("larger configured attachments cross more than 100 bounded encrypted chunks",async t=>{
  const h=await connectedHomes();t.after(h.close);
  for(const home of [h.a,h.b]) await home.admin.put("/api/admin/delivery-policy").set(headers).send({...deliveryPolicy(home.db),attachmentBytes:6*1024*1024}).expect(200);
  const data=Buffer.alloc(5*1024*1024,23),id=randomUUID();
  await h.ad.rpc("message.send",{id,destination:{peerId:h.ap,deviceId:h.ba},text:"",
    attachment:{mime:"video/mp4",base64:data.toString("base64url"),size:data.length,sha256:sha256(data)}});
  const stored=h.b.db.prepare("SELECT media FROM network_messages WHERE id=?").get(id)!;
  assert.deepEqual(Buffer.from(stored.media as Uint8Array),data);
});
test("memberships have independent keys, aliases and invitations; LAN-test credentials cannot be shared",async t=>{
  const h=await household(":memory:",true);t.after(h.close);
  const d=await device(h),testDevice=await device(h,"Test browser","lan-test"),first=await member(h);
  const otherWorker=await unstable_dev("relay/src/index.ts",{config:"relay/wrangler.jsonc",port:0,local:true,persist:false,persistTo:join(temporary,"other"),
    logLevel:"error",vars:{ENROLLMENT_CODE:"test-private-enrollment-code"},experimental:{disableExperimentalWarning:true,watch:false,disableDevRegistry:true}});
  t.after(()=>otherWorker.stop());
  const second=await member(h,`http://127.0.0.1:${otherWorker.port}`),a=h.federation.member(first),b=h.federation.member(second);
  assert.notEqual(a.public_id,b.public_id);
  assert.notEqual(JSON.parse(a.identity).card.pq,JSON.parse(b.identity).card.pq);
  assert.notEqual(h.federation.alias(first,d.id).public_id,h.federation.alias(second,d.id).public_id);
  assert.throws(()=>h.federation.alias(first,testDevice.id));
  const code=(await h.admin.post("/api/admin/federation/invitations").set(headers).send({membershipId:first}).expect(201)).body.code;
  await h.admin.post("/api/admin/federation/accept").set(headers).send({membershipId:second,code}).expect(400);
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM group_peers").get()!.n,0);
});
