import { test } from "node:test";
import assert from "node:assert/strict";
import { createIdentity,signDual,verifyDual,nativeCapabilities,SUITE } from "../src/live/crypto.js";
import { SecureEndpoint } from "../src/live/session.js";
import { DeliveryError } from "../src/errors.js";
test("native PQ and hybrid HPKE support; both signatures are mandatory",async () => {
  await nativeCapabilities();
  const i=await createIdentity("Test"),signature=await signDual(i,"message");
  assert.ok(await verifyDual(i.card,"message",signature));
  assert.equal(await verifyDual(i.card,"changed",signature),false);
  assert.equal(await verifyDual(i.card,"message",{ ...signature,pq:"" }),false);
  assert.equal(await verifyDual(i.card,"message",{ ...signature,ed:"" }),false);
});
test("suite downgrade, identity substitution and modified ciphertext/AAD never dispatch",async () => {
  for (const attack of ["suite","identity","ciphertext","aad"]) {
    const a=await createIdentity("A"),b=await createIdentity("B");let calls=0;
    let left!:SecureEndpoint,right!:SecureEndpoint;
    left=new SecureEndpoint(a.card.id,a,async () => b.card,(_,input) => {
      const frame=structuredClone(input) as Record<string,unknown>;
      if(frame.kind==="hello" && attack==="suite")frame.suite="classical";
      if(frame.kind==="hello" && attack==="identity")frame.from=crypto.randomUUID();
      if(frame.kind==="chunk" && attack==="ciphertext")frame.data=(String(frame.data).startsWith("A") ? "B" : "A")+String(frame.data).slice(1);
      if(frame.kind==="chunk" && attack==="aad")frame.deadline=Number(frame.deadline)+1;
      void right.receive(a.card.id,frame);
    },async () => null,200);
    right=new SecureEndpoint(b.card.id,b,async () => a.card,(_,frame) => { void left.receive(b.card.id,frame); },async () => { calls++;return "bad"; },200);
    try { await assert.rejects(()=>left.request(b.card.id,"must not dispatch"));assert.equal(calls,0,attack); }
    finally { left.clear();right.clear(); }
  }
});
test("inbound queue admission remains bounded while key lookup is stalled",async () => {
  const identity=await createIdentity("Gateway"),peer=crypto.randomUUID();
  let release!:()=>void,lookups=0;
  const gate=new Promise<void>(r=>{release=r});
  const endpoint=new SecureEndpoint(identity.card.id,identity,async()=>{lookups++;await gate;return undefined},()=>{},async()=>null);
  const frame={kind:"hello",suite:SUITE,id:crypto.randomUUID(),from:peer,to:identity.card.id,expires:Date.now()+10000,key:"",signature:{ed:"",pq:""}};
  try {
    const work=[];for(let i=0;i<1000;i++)work.push(endpoint.receive(peer,frame));
    release();await Promise.all(work);assert.ok(lookups<=64);
  } finally { release();endpoint.clear(); }
});
test("mutually authenticated fresh HPKE sessions stream content and reject tampering/replay",async () => {
  const a=await createIdentity("Alice"),b=await createIdentity("Bob");
  const frames:unknown[]=[];
  let left!:SecureEndpoint,right!:SecureEndpoint;
  left=new SecureEndpoint(a.card.id,a,async peer => peer===b.card.id ? b.card : undefined,(peer,f) => { frames.push(f);void right.receive(a.card.id,f); },async () => "left",1500);
  right=new SecureEndpoint(b.card.id,b,async peer => peer===a.card.id ? a.card : undefined,(peer,f) => { frames.push(f);void left.receive(b.card.id,f); },async (_,body) => body,1500);
  try {
    const payload={ message:"Sensitive message",attachment:"x".repeat(200000) };
    assert.deepEqual(await left.request(b.card.id,payload),payload);
    assert.ok(!JSON.stringify(frames).includes("Sensitive message"));
    const chunk=frames.find(f => (f as {kind:string}).kind==="chunk")!;
    await right.receive(a.card.id,chunk); // Replayed ciphertext cannot produce another valid RPC.
    await assert.rejects(() => left.request(b.card.id,"after replay"));
  } finally { left.clear();right.clear(); }
});
test("authenticated window credits bound streaming without increasing receive queues",async()=>{
  const a=await createIdentity("A"),b=await createIdentity("B");
  let left!:SecureEndpoint,right!:SecureEndpoint,chunks=0,release=false,seen!:()=>void,calls=0;
  const firstCredit=new Promise<void>(resolve=>{seen=resolve;}),held:unknown[]=[];
  left=new SecureEndpoint(a.card.id,a,async()=>b.card,(_,frame)=>{
    if((frame as {kind:string}).kind==="chunk")chunks++;
    void right.receive(a.card.id,frame);
  },async()=>null,2000);
  right=new SecureEndpoint(b.card.id,b,async()=>a.card,(_,frame)=>{
    if(!release && (frame as {kind:string}).kind==="credit"){held.push(frame);seen();return;}
    void left.receive(b.card.id,frame);
  },async()=>{calls++;return "accepted";},2000);
  try{
    const operation=left.request(b.card.id,{text:"x".repeat(600000)});
    await firstCredit;
    assert.equal(chunks,8);assert.equal(calls,0);
    release=true;
    for(const frame of held)await left.receive(b.card.id,frame);
    assert.equal(await operation,"accepted");assert.equal(calls,1);
  }finally{left.clear();right.clear();}
});
test("network-buffered ciphertext past its handoff deadline cannot become a late message",async () => {
  const a=await createIdentity("A"),b=await createIdentity("B");
  let left!:SecureEndpoint,right!:SecureEndpoint,hold=false,calls=0;
  const buffered:unknown[]=[];
  left=new SecureEndpoint(a.card.id,a,async () => b.card,(_peer,frame) => {
    if (hold && (frame as {kind:string}).kind==="chunk") buffered.push(frame);else void right.receive(a.card.id,frame);
  },async () => null,500);
  right=new SecureEndpoint(b.card.id,b,async () => a.card,(_peer,frame) => { void left.receive(b.card.id,frame); },async () => { calls++;return "accepted"; },500);
  try {
    assert.equal(await left.request(b.card.id,"warm session"),"accepted");
    hold=true;
    await assert.rejects(() => left.request(b.card.id,"must not arrive later",Date.now()+50),/unconfirmed/);
    // Timers may fire fractionally early; explicitly cross the signed deadline.
    await new Promise(resolve => setTimeout(resolve,20));
    for (const frame of buffered) await right.receive(a.card.id,frame);
    assert.equal(calls,1);
  } finally { left.clear();right.clear(); }
});
test("disconnect after destination dispatch reports unconfirmed, never definitely unsent",async () => {
  const a=await createIdentity("A"),b=await createIdentity("B");
  let left!:SecureEndpoint,right!:SecureEndpoint,calls=0,holdResponse=false,entered!:()=>void;
  const dispatched=new Promise<void>(r => { entered=r; });
  left=new SecureEndpoint(a.card.id,a,async () => b.card,(_,f) => { void right.receive(a.card.id,f); },async () => null,500);
  right=new SecureEndpoint(b.card.id,b,async () => a.card,
    (_,f) => { if(!holdResponse)void left.receive(b.card.id,f); },async () => { calls++;if(calls===2)entered();return "accepted"; },500);
  try {
    assert.equal(await left.request(b.card.id,"warm"),"accepted");
    holdResponse=true;
    const operation=left.request(b.card.id,"accepted without ack").catch(e => e);
    // Wait for a second invocation, not the already-resolved warm-up promise.
    await Promise.race([dispatched,operation.then(() => { throw new Error("Destination never dispatched"); })]);
    left.unavailable(b.card.id);
    const error=await operation;assert.ok(error instanceof DeliveryError);assert.equal(error.outcome,"unconfirmed");
  } finally { left.clear();right.clear(); }
});
test("a deadline crossed while awaiting native decryption prevents dispatch",async () => {
  const a=await createIdentity("A"),b=await createIdentity("B");
  let left!:SecureEndpoint,right!:SecureEndpoint,calls=0,started!:()=>void,release!:()=>void;
  const entered=new Promise<void>(r => { started=r; }),gate=new Promise<void>(r => { release=r; });
  left=new SecureEndpoint(a.card.id,a,async () => b.card,(_,f) => { void right.receive(a.card.id,f); },async () => null,500);
  right=new SecureEndpoint(b.card.id,b,async () => a.card,(_,f) => { void left.receive(b.card.id,f); },async () => { calls++;return "accepted"; },500);
  const decrypt=crypto.subtle.decrypt;
  try {
    await left.request(b.card.id,"warm");
    crypto.subtle.decrypt=async (...args:Parameters<SubtleCrypto["decrypt"]>) => {
      const value=await decrypt.apply(crypto.subtle,args);started();await gate;return value;
    };
    const deadline=Date.now()+100,operation=left.request(b.card.id,"must expire",deadline).catch(e => e);
    await Promise.race([entered,operation.then(() => { throw new Error("Request never reached decryption"); })]);
    await new Promise(r => setTimeout(r,Math.max(0,deadline-Date.now())+20));release();
    await right.receive("unrelated",{});
    const error=await operation;assert.ok(error instanceof DeliveryError);assert.equal(error.outcome,"unconfirmed");
    assert.equal(calls,1);
  } finally { release();crypto.subtle.decrypt=decrypt;left.clear();right.clear(); }
});
