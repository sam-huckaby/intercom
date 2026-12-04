import assert from "node:assert/strict";
import request from "supertest";
import {randomUUID} from "node:crypto";
import {openDatabase} from "../src/database.js";
import {createApp} from "../src/app.js";
import {Federation} from "../src/federation.js";
import {signingKey,signPacket,verifyPacket,nonce} from "../src/signing.js";

export const headers={"X-Intercom-Request":"1","Content-Type":"application/json"};
export const v4headers={...headers,"X-Intercom-Request":"4"};
export const caps={composeText:true,captureAudio:false,captureImage:false,captureVideo:false,displayText:true,displayImages:true,playAudio:true,playVideo:true};
export async function household(path=":memory:",testMessenger=false,exportDir?:string) {
  const db=openDatabase(path),federation=new Federation(db,{allowHttp:true});
  const app=createApp(db,{setupToken:"setup",federation,testMessenger,exportDir}),admin=request.agent(app);
  await admin.post("/api/setup").set(headers).send({token:"setup",household:"Test home",password:"household-password"}).expect(201);
  return {db,federation,app,admin,close:async()=>{await federation.stop();db.close();}};
}
export type Household=Awaited<ReturnType<typeof household>>;
export async function enroll(h:Household,name="Device",scope="device",extra:Record<string,unknown>={}) {
  const key=signingKey();
  const invitation=(await h.admin.post("/api/admin/devices/invitations").set(headers).send({scope,...extra}).expect(201)).body;
  const unsigned={invitationId:invitation.invitationId,secret:invitation.secret,name,publicKey:key.publicKey,capabilities:caps,clientNonce:nonce()};
  const enrollment=(await request(h.app).post("/api/v4/enroll").set(v4headers).send({...unsigned,signature:signPacket(key,"intercom-v4/enrollment",unsigned)}).expect(202)).body;
  const {signature,...answer}=enrollment;
  assert.ok(verifyPacket(invitation.gatewayPublicKey,"intercom-v4/enrollment-answer",answer,signature));
  return {key,invitation,enrollment,unsigned};
}
export async function device(h:Household,name="Device",scope="device") {
  const e=await enroll(h,name,scope);
  const approval=await h.admin.post(`/api/admin/devices/enrollments/${e.enrollment.enrollmentId}/approve`).set(headers).send({code:e.enrollment.code}).expect(200);
  const id=approval.body.deviceId as string,client=await authenticate(h,id,e.key,e.invitation.gatewayPublicKey);
  return {id,...e,...client};
}
export async function authenticate(h:Household,id:string,key:ReturnType<typeof signingKey>,gatewayPublicKey:string) {
  const challenge=nonce();
  const {body:answer}=await request(h.app).post("/api/v4/session/challenge").set(v4headers).send({deviceId:id,challenge}).expect(200);
  const {signature,...transcript}=answer;
  assert.equal(transcript.clientChallenge,challenge);
  assert.ok(verifyPacket(gatewayPublicKey,"intercom-v4/handshake-answer",transcript,signature));
  await request(h.app).post("/api/v4/session/confirm").set(v4headers).send({sessionId:transcript.sessionId,signature:signPacket(key,"intercom-v4/handshake-confirm",transcript)}).expect(200);
  let sequence=0,responseSequence=0;
  const packet=(operation:string,body:Record<string,unknown>={})=>{
    const p={protocol:4,sessionId:transcript.sessionId,sequence:++sequence,requestId:randomUUID(),operation,body};
    return {...p,signature:signPacket(key,"intercom-v4/request",p)};
  };
  async function raw(operation:string,body:Record<string,unknown>={}) {
    const p=packet(operation,body);
    const r=await request(h.app).post("/api/v4/rpc").set(v4headers).send(p).expect(200);
    const {signature,...value}=r.body;
    assert.ok(verifyPacket(gatewayPublicKey,"intercom-v4/response",value,signature));
    assert.equal(value.requestId,p.requestId);assert.ok(value.sequence>responseSequence);responseSequence=value.sequence;
    return value;
  }
  async function rpc<T=any>(operation:string,body:Record<string,unknown>={}):Promise<T> {
    const r=await raw(operation,body);assert.equal(r.ok,true,JSON.stringify(r.error));return r.result as T;
  }
  return {rpc,raw,packet,sessionId:transcript.sessionId};
}
