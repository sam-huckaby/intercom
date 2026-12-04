import {test} from "node:test";
import assert from "node:assert/strict";
import request from "supertest";
import {randomUUID} from "node:crypto";
import {household,headers,v4headers,caps,authenticate,type Household} from "./helpers.js";
import {signingKey,signPacket,verifyPacket,nonce} from "../src/signing.js";
import {canonical} from "../src/wire.js";
import {sha256} from "../src/protocol.js";
import {AddressPairing} from "../src/pairing.js";

function proposal(scope="device") {
  const key=signingKey(),clientNonce=nonce();
  const body={protocol:4,requestId:randomUUID(),name:"Kitchen display",publicKey:key.publicKey,capabilities:caps,scope,
    commitment:sha256(canonical(["intercom-v4/pairing-commitment",clientNonce]))};
  return {key,clientNonce,body,packet:{...body,signature:signPacket(key,"intercom-v4/pairing-request",body)}};
}
async function start(h:Household,scope="device") {
  const p=proposal(scope),offer=(await request(h.app).post("/api/v4/pairing/request").set(v4headers).send(p.packet).expect(202)).body;
  const {signature,...unsigned}=offer;
  assert.ok(verifyPacket(offer.gatewayPublicKey,"intercom-v4/pairing-offer",unsigned,signature));
  assert.deepEqual(offer.request,p.body);
  const proof={pairingId:offer.pairingId,offerHash:sha256(canonical(offer)),clientNonce:p.clientNonce};
  return {...p,offer,proof,confirmation:{...proof,signature:signPacket(p.key,"intercom-v4/pairing-confirm",proof)}};
}
async function pair(h:Household,scope="device") {
  const p=await start(h,scope);
  const answer=(await request(h.app).post("/api/v4/pairing/confirm").set(v4headers).send(p.confirmation).expect(202)).body;
  const {signature,code,...transcript}=answer;
  assert.ok(verifyPacket(answer.gatewayPublicKey,"intercom-v4/pairing-answer",{...transcript,code},signature));
  assert.equal(code,String(Number.parseInt(sha256(canonical(transcript)).slice(0,12),16)%1000000).padStart(6,"0"));
  assert.deepEqual(answer.offer,p.offer);
  assert.equal(answer.enrollmentId,p.offer.pairingId);
  return {...p,answer};
}
test("address-only pairing requires no invitation and grants no authority until administrator enters device code",async t=>{
  const h=await household();t.after(h.close);
  const p=await pair(h);
  const rows=(await h.admin.get("/api/admin/devices/enrollments").expect(200)).body;
  assert.equal(rows[0].method,"address");assert.equal(rows[0].code,null);assert.equal(rows[0].scope,"device");
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM devices").get()!.n,0);
  await request(h.app).post(`/api/admin/devices/enrollments/${p.answer.enrollmentId}/approve`).set(headers).send({code:p.answer.code}).expect(401);
  const wrong=p.answer.code==="000000" ? "111111" : "000000";
  await h.admin.post(`/api/admin/devices/enrollments/${p.answer.enrollmentId}/approve`).set(headers).send({code:wrong}).expect(403);
  const id=(await h.admin.post(`/api/admin/devices/enrollments/${p.answer.enrollmentId}/approve`).set(headers).send({code:p.answer.code}).expect(200)).body.deviceId;
  const client=await authenticate(h,id,p.key,p.answer.gatewayPublicKey);
  assert.equal((await client.rpc("directory.list")).deviceId,id);
});
test("commit-reveal binds both signatures, the entire offer and hidden device nonce before pending authority exists",async t=>{
  const h=await household();t.after(h.close);const p=await start(h);
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM enrollments").get()!.n,0);
  for(const proof of [{...p.proof,offerHash:"0".repeat(64)},{...p.proof,clientNonce:nonce()}]) {
    await request(h.app).post("/api/v4/pairing/confirm").set(v4headers)
      .send({...proof,signature:signPacket(p.key,"intercom-v4/pairing-confirm",proof)}).expect(401);
  }
  await request(h.app).post("/api/v4/pairing/confirm").set(v4headers).send({...p.confirmation,signature:signPacket(signingKey(),"intercom-v4/pairing-confirm",p.proof)}).expect(401);
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM enrollments").get()!.n,0);
  await request(h.app).post("/api/v4/pairing/confirm").set(v4headers).send(p.confirmation).expect(202);
});
test("exact request/confirmation retries preserve one transcript/code; changed replays cannot create or reroll enrollments",async t=>{
  const h=await household();t.after(h.close);const p=await pair(h);
  assert.deepEqual((await request(h.app).post("/api/v4/pairing/request").set(v4headers).send(p.packet).expect(202)).body,p.offer);
  assert.deepEqual((await request(h.app).post("/api/v4/pairing/confirm").set(v4headers).send(p.confirmation).expect(202)).body,p.answer);
  const body={...p.body,name:"Altered"};
  await request(h.app).post("/api/v4/pairing/request").set(v4headers).send({...body,signature:signPacket(p.key,"intercom-v4/pairing-request",body)}).expect(409);
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM enrollments").get()!.n,1);
  const synthetic=h.db.prepare("SELECT * FROM invites").get()!;
  await request(h.app).post("/api/v4/enroll").set(v4headers).send({
    invitationId:synthetic.id,secret:"a".repeat(43),name:p.body.name,publicKey:p.key.publicKey,capabilities:caps,clientNonce:p.clientNonce,signature:p.packet.signature,
  }).expect(401);
});
test("address pairing cannot request phone/relay authority or bypass browser test restrictions",async t=>{
  const h=await household();t.after(h.close);
  await request(h.app).post("/api/v4/pairing/request").set(v4headers).send(proposal("phone").packet).expect(400);
  await request(h.app).post("/api/v4/pairing/request").set(v4headers).send(proposal("lan-test").packet).expect(403);
  const p=proposal(),body={...p.body,membershipId:randomUUID()};
  await request(h.app).post("/api/v4/pairing/request").set(v4headers).send({...body,signature:signPacket(p.key,"intercom-v4/pairing-request",body)}).expect(400);
  const testHome=await household(":memory:",true);t.after(testHome.close);
  const browser=await pair(testHome,"lan-test");
  assert.equal(testHome.db.prepare("SELECT scope FROM invites").get()!.scope,"lan-test");
  assert.equal(browser.offer.request.scope,"lan-test");
});
test("five wrong code attempts lock approval; rejected requests cannot be revived by confirmation replay",async t=>{
  const h=await household();t.after(h.close);const p=await pair(h);
  const path=`/api/admin/devices/enrollments/${p.answer.enrollmentId}`;
  for(let i=0;i<5;i++)await h.admin.post(path+"/approve").set(headers).send({code:p.answer.code==="000000"?"111111":"000000"}).expect(403);
  await h.admin.post(path+"/approve").set(headers).send({code:p.answer.code}).expect(429);
  assert.throws(()=>new AddressPairing(h.db,p.answer.gatewayPublicKey,(_c,b)=>b).checkCode(p.answer.enrollmentId,p.answer.code,p.answer.code),
    /PAIRING_CODE_ATTEMPTS_EXHAUSTED/);
  await h.admin.delete(path).set(headers).send({}).expect(200);
  await request(h.app).post("/api/v4/pairing/confirm").set(v4headers).send(p.confirmation).expect(202);
  assert.equal(h.db.prepare("SELECT count(*) AS n FROM enrollments").get()!.n,0);
  await h.admin.post(path+"/approve").set(headers).send({code:p.answer.code}).expect(403);
});
test("offers and unapproved codes expire; global admission is bounded without idle database writes",async t=>{
  const h=await household();t.after(h.close);const p=await pair(h);
  const date=Date.now;
  try {
    Date.now=()=>date()+600001;
    await request(h.app).post("/api/v4/pairing/confirm").set(v4headers).send(p.confirmation).expect(403);
    await h.admin.post(`/api/admin/devices/enrollments/${p.answer.enrollmentId}/approve`).set(headers).send({code:p.answer.code}).expect(403);
  }finally{Date.now=date;}
  // One of this minute's 20 new offers is already consumed above.
  for(let i=0;i<19;i++)await request(h.app).post("/api/v4/pairing/request").set(v4headers).send(proposal().packet).expect(202);
  await request(h.app).post("/api/v4/pairing/request").set(v4headers).send(proposal().packet).expect(429);
});
