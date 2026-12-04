import type { SenderContext, RecipientContext,Key } from "hpke";
import { z } from "zod";
import { GatewayError,DeliveryError } from "../errors.js";
import { b64,unb64,bytes,text,signDual,verifyDual,suite,SUITE,MAX_RPC_BYTES,CHUNK_BYTES,type Card,type Identity,type DualSignature } from "./crypto.js";
import {canonical,strictJson} from "../wire.js";

const signatureSchema = z.object({ ed:z.string().max(100),pq:z.string().max(5000) }).strict();
const helloSchema = z.object({
  kind:z.literal("hello"),suite:z.literal(SUITE),id:z.uuid(),from:z.string().max(100),to:z.string().max(100),
  expires:z.number().int(),key:z.string().max(4000),signature:signatureSchema,
}).strict();
const answerSchema = z.object({
  kind:z.literal("answer"),id:z.uuid(),key:z.string().max(4000),enc:z.string().max(4000),signature:signatureSchema,
}).strict();
const finishSchema = z.object({ kind:z.literal("finish"),id:z.uuid(),enc:z.string().max(4000),signature:signatureSchema }).strict();
const chunkSchema = z.object({
  kind:z.literal("chunk"),id:z.uuid(),stream:z.uuid(),index:z.number().int().min(0).max(299),
  total:z.number().int().min(1).max(300),deadline:z.number().int(),data:z.string().max(70000),
}).strict();
const creditSchema=z.object({kind:z.literal("credit"),id:z.uuid(),stream:z.uuid(),index:z.number().int().min(0).max(299),data:z.string().max(100)}).strict();
const frameSchema = z.union([helloSchema,answerSchema,finishSchema,chunkSchema,creditSchema]);
type Frame = z.infer<typeof frameSchema>;
type Hello = z.infer<typeof helloSchema>;
type Answer = z.infer<typeof answerSchema>;
type Session = {
  id:string;peer:string;card:Card;expires:number;hello:Hello;
  answer?:Answer;privateKey?:Key;send?:SenderContext;receive?:RecipientContext;
  ready:Promise<void>;resolve:()=>void;reject:(error:Error)=>void;sendTail:Promise<void>;sealTail:Promise<void>;
  credits:Map<string,{resolve:()=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout>}>;
};
type Pending = { peer:string;sent:boolean;resolve:(value:unknown)=>void;reject:(error:Error)=>void;timer:ReturnType<typeof setTimeout> };

/**
 * Application framing around native HPKE. This wrapper is NOT independently
 * audited. Each session has fresh recipient KEM keys and mutually signed transcripts.
 * No session or partial payload is persisted or resumed after disconnection.
 */
export class SecureEndpoint {
  private sessions = new Map<string,Session>();
  private preferred = new Map<string,string>();
  private pending = new Map<string,Pending>();
  private streams = new Map<string,{ parts:Uint8Array[];total:number;size:number;at:number;deadline:number }>();
  private inbound = Promise.resolve();
  private dispatching = 0;
  private queued=0;
  private queuedBytes=0;
  private generation=0;
  constructor(
    readonly id:string,private identity:Identity,
    private lookup:(peer:string)=>Promise<Card|undefined>,
    private emit:(target:string,frame:unknown)=>void|Promise<void>,
    private dispatch:(peer:string,request:unknown,deadline:number)=>Promise<unknown>,
    private timeoutMs = 10000,
  ) {}
  private transcript(hello:Hello,answer?:Omit<Answer,"signature">,enc?:string) {
    return canonical([SUITE,hello,answer ?? null,enc ?? null]);
  }
  private make(peer:string,card:Card,hello:Hello):Session {
    let resolve!:()=>void,reject!:(e:Error)=>void;
    const ready = new Promise<void>((yes,no) => { resolve=yes;reject=no; });
    // A responder may never get a finish; rejection is also observed by request().
    void ready.catch(() => {});
    const session:Session = { id:hello.id,peer,card,hello,expires:Date.now()+5*60_000,ready,resolve,reject,sendTail:Promise.resolve(),sealTail:Promise.resolve(),credits:new Map() };
    this.sessions.set(session.id,session);return session;
  }
  private async initiate(peer:string) {
    const old = this.sessions.get(this.preferred.get(peer) ?? "");
    if (old && old.expires > Date.now()) return old;
    const card = await this.lookup(peer);if (!card) throw new Error("Peer is not approved");
    if (this.sessions.size >= 128) throw new GatewayError(429,"Secure session limit reached");
    const s = suite(),keys = await s.GenerateKeyPair();
    const unsigned = { kind:"hello" as const,suite:SUITE as typeof SUITE,id:crypto.randomUUID(),from:this.id,to:peer,expires:Date.now()+this.timeoutMs,key:b64(await s.SerializePublicKey(keys.publicKey)) };
    const hello:Hello = { ...unsigned,signature:await signDual(this.identity,canonical(unsigned)) };
    const state = this.make(peer,card,hello);state.privateKey=keys.privateKey;
    this.preferred.set(peer,state.id);
    await this.emit(peer,hello);return state;
  }
  receive(peer:string,input:unknown) {
    let size:number;
    try { size=bytes(JSON.stringify(input)).length; } catch { return Promise.resolve(); }
    if (size>96000 || this.queued>=64 || this.queuedBytes+size>2*1024*1024) {
      this.unavailable(peer);return Promise.resolve();
    }
    const generation=this.generation;
    this.queued++;this.queuedBytes+=size;
    this.inbound = this.inbound.then(async () => {
      try { if (generation===this.generation) await this.handle(peer,frameSchema.parse(input)); }
      catch {
        // Authentication/framing failures invalidate affected sessions; never downgrade.
        this.unavailable(peer);
      } finally { this.queued--;this.queuedBytes-=size; }
    });
    return this.inbound;
  }
  private async handle(peer:string,f:Frame) {
    for (const [id,s] of this.sessions) if (s.expires < Date.now() || ((!s.send || !s.receive) && s.hello.expires<Date.now())) {
      s.reject(new Error("Session expired"));this.sessions.delete(id);
      for (const key of this.streams.keys()) if (key.startsWith(`${id}/`)) this.streams.delete(key);
    }
    for (const [id,s] of this.streams) if (s.at < Date.now()-this.timeoutMs) this.streams.delete(id);
    if (f.kind === "hello") {
      if (f.from !== peer || f.to !== this.id || f.expires < Date.now() || f.expires > Date.now()+30000 || this.sessions.has(f.id)) throw new Error("Handshake rejected");
      const card = await this.lookup(peer);
      if (!card || this.sessions.size>=128 || Array.from(this.sessions.values()).filter(s => s.peer===peer).length>=2) throw new Error("Unknown peer or session limit");
      const { signature,...unsigned } = f;
      if (!await verifyDual(card,canonical(unsigned),signature)) throw new Error("Invalid hello");
      const hpke = suite(),keys = await hpke.GenerateKeyPair();
      const info = bytes(this.transcript(f));
      const sender = await hpke.SetupSender(await hpke.DeserializePublicKey(unb64(f.key)),{ info });
      const answer = { kind:"answer" as const,id:f.id,key:b64(await hpke.SerializePublicKey(keys.publicKey)),enc:b64(sender.encapsulatedSecret) };
      const state = this.make(peer,card,f);state.privateKey=keys.privateKey;state.send=sender.ctx;
      state.answer={ ...answer,signature:await signDual(this.identity,this.transcript(f,answer)) };
      await this.emit(peer,state.answer);return;
    }
    const state = this.sessions.get(f.id);
    if (!state || state.peer !== peer || state.expires < Date.now()) throw new Error("Unknown session");
    if (f.kind === "answer") {
      if (state.answer || !state.privateKey) throw new Error("Unexpected handshake answer");
      const { signature,...answer } = f;
      if (!await verifyDual(state.card,this.transcript(state.hello,answer),signature)) throw new Error("Invalid answer");
      const hpke = suite(),info = bytes(this.transcript(state.hello));
      state.receive = await hpke.SetupRecipient(state.privateKey,unb64(f.enc),{ info });
      const sender = await hpke.SetupSender(await hpke.DeserializePublicKey(unb64(f.key)),{ info:bytes(this.transcript(state.hello,answer)) });
      state.send=sender.ctx;state.answer=f;state.privateKey=undefined;
      const enc=b64(sender.encapsulatedSecret);
      await this.emit(peer,{ kind:"finish",id:state.id,enc,signature:await signDual(this.identity,this.transcript(state.hello,answer,enc)) });
      state.resolve();return;
    }
    if (f.kind === "finish") {
      if (!state.answer || state.receive || !state.privateKey) throw new Error("Unexpected finish");
      const { signature:_,...answer } = state.answer;
      if (!await verifyDual(state.card,this.transcript(state.hello,answer,f.enc),f.signature)) throw new Error("Invalid finish");
      state.receive = await suite().SetupRecipient(state.privateKey,unb64(f.enc),{ info:bytes(this.transcript(state.hello,answer)) });
      state.privateKey=undefined;state.resolve();return;
    }
    if (!state.receive) throw new Error("Handshake incomplete");
    if(f.kind==="credit") {
      const aad=bytes(canonical([SUITE,state.id,peer,this.id,"credit",f.stream,f.index]));
      if((await state.receive.Open(unb64(f.data),aad)).length!==0) throw new Error("Invalid credit");
      const key=`${f.stream}/${f.index}`,credit=state.credits.get(key);
      if(!credit) throw new Error("Unexpected stream credit");
      clearTimeout(credit.timer);state.credits.delete(key);credit.resolve();return;
    }
    if (f.deadline<Date.now() || f.deadline>Date.now()+30000) throw new Error("Expired live handoff");
    const aad = bytes(canonical([SUITE,state.id,peer,this.id,f.stream,f.index,f.total,f.deadline]));
    const part = await state.receive.Open(unb64(f.data),aad);
    if (f.deadline<=Date.now() || this.sessions.get(state.id)!==state) throw new Error("Expired live handoff");
    const key = `${state.id}/${f.stream}`;
    const stream = this.streams.get(key) ?? { parts:[],total:f.total,size:0,at:Date.now(),deadline:f.deadline };
    const buffered=Array.from(this.streams.values()).reduce((n,s) => n+s.size,0);
    if (stream.total !== f.total || stream.deadline!==f.deadline || stream.parts.length !== f.index || stream.size+part.length > MAX_RPC_BYTES || this.streams.size>=16 || buffered+part.length>16*1024*1024) throw new Error("Invalid stream");
    stream.parts.push(part);stream.size+=part.length;this.streams.set(key,stream);
    if((f.index+1)%8===0 || f.index+1===f.total) {
      // Authenticated window credit, not a delivery/archival acknowledgment.
      await this.seal(state,new Uint8Array(),bytes(canonical([SUITE,state.id,this.id,peer,"credit",f.stream,f.index])),
        data=>({kind:"credit",id:state.id,stream:f.stream,index:f.index,data:b64(data)}),f.deadline);
    }
    if (stream.parts.length !== stream.total) return;
    this.streams.delete(key);
    const all = new Uint8Array(stream.size);let offset=0;for (const p of stream.parts) { all.set(p,offset);offset+=p.length; }
    const rpc = z.object({ type:z.enum(["request","response"]),id:z.uuid(),body:z.unknown(),ok:z.boolean().optional() }).strict().parse(strictJson(text(all)));
    if (rpc.type === "response") {
      const pending=this.pending.get(rpc.id);
      if (pending?.peer === peer) {
        clearTimeout(pending.timer);this.pending.delete(rpc.id);
        if (rpc.ok) pending.resolve(rpc.body);
        else {
          const error=z.object({ error:z.string(),status:z.number().int().min(400).max(599),outcome:z.enum(["failed","unconfirmed"]).optional() }).safeParse(rpc.body);
          pending.reject(error.success ? error.data.outcome ? new DeliveryError(error.data.outcome,error.data.error) : new GatewayError(error.data.status,error.data.error) : new GatewayError(503,"Gateway rejected request"));
        }
      }
    } else {
      if (this.dispatching >= 32) throw new Error("Too many concurrent operations");
      this.dispatching++;
      // Do not hold the inbound decryption queue while business logic makes a
      // nested live request (e.g. browser -> own gateway -> remote gateway).
      void (async () => {
        let body:unknown,ok=true;
        try {
          if (f.deadline<=Date.now() || this.sessions.get(state.id)!==state) throw new DeliveryError("failed","Live handoff expired before dispatch");
          body=await this.dispatch(peer,rpc.body,f.deadline);
        } catch(e) {
          ok=false;body={ error:e instanceof Error ? e.message : "Gateway rejected request",status:e instanceof GatewayError ? e.status : 503,...(e instanceof DeliveryError ? { outcome:e.outcome } : {}) };
        }
        try { await this.send(state,{ type:"response",id:rpc.id,body,ok },f.deadline); } catch { /* Connection disappeared: caller reports unconfirmed. */ }
        finally { this.dispatching--; }
      })();
    }
  }
  private seal(state:Session,data:Uint8Array,aad:Uint8Array,frame:(encrypted:Uint8Array)=>unknown,deadline:number) {
    state.sealTail=state.sealTail.then(async()=>{
      if(!state.send || this.sessions.get(state.id)!==state) throw new Error("Session unavailable");
      const encrypted=await state.send.Seal(data,aad);
      if(deadline<=Date.now() || this.sessions.get(state.id)!==state) throw new Error("Live handoff deadline exceeded");
      await this.emit(state.peer,frame(encrypted));
    });
    return state.sealTail;
  }
  private async send(state:Session,payload:unknown,deadline:number,onSent?:()=>void) {
    const data=bytes(canonical(payload));
    if (data.length > MAX_RPC_BYTES || !state.send) throw new Error("Request too large or session incomplete");
    state.sendTail = state.sendTail.then(async () => {
      const stream=crypto.randomUUID(),total=Math.max(1,Math.ceil(data.length/CHUNK_BYTES));
      for (let start=0;start<total;start+=8) {
        const end=Math.min(start+8,total),creditKey=`${stream}/${end-1}`;
        const credited=new Promise<void>((resolve,reject)=>{
          const timer=setTimeout(()=>{state.credits.delete(creditKey);reject(new Error("Stream credit deadline exceeded"));},Math.max(1,deadline-Date.now()));
          state.credits.set(creditKey,{resolve,reject,timer});
        });
        void credited.catch(()=>{});
        try {
          for(let index=start;index<end;index++) {
            if (deadline<=Date.now() || this.sessions.get(state.id)!==state) throw new Error("Live handoff deadline exceeded");
            const aad=bytes(canonical([SUITE,state.id,this.id,state.peer,stream,index,total,deadline]));
            await this.seal(state,data.subarray(index*CHUNK_BYTES,(index+1)*CHUNK_BYTES),aad,
              encrypted=>({kind:"chunk",id:state.id,stream,index,total,deadline,data:b64(encrypted)}),deadline);
            onSent?.();
          }
          await credited;
        } catch(error) {
          const credit=state.credits.get(creditKey);
          if(credit){clearTimeout(credit.timer);state.credits.delete(creditKey);credit.reject(new Error("Stream stopped"));}
          throw error;
        }
      }
    });
    return state.sendTail;
  }
  async request(peer:string,body:unknown,deadline=Date.now()+this.timeoutMs) {
    if (deadline<=Date.now()) throw new DeliveryError("failed","Live handoff deadline exceeded; not handed off");
    const id=crypto.randomUUID();
    if (this.pending.size >= 32) throw new Error("Too many outstanding requests");
    const result = new Promise<unknown>((resolve,reject) => {
      const timer=setTimeout(() => {
        const pending=this.pending.get(id);
        this.pending.delete(id);reject(new DeliveryError(pending?.sent ? "unconfirmed" : "failed"));
        this.unavailable(peer);
      },Math.min(this.timeoutMs,deadline-Date.now()));
      this.pending.set(id,{ peer,sent:false,resolve,reject,timer });
    });
    void result.catch(() => {});
    try {
      const state=await this.initiate(peer);
      await Promise.race([state.ready,result.then(() => {})]);
      if (this.pending.has(id)) await this.send(state,{ type:"request",id,body },deadline,() => { const p=this.pending.get(id);if (p) p.sent=true; });
    } catch(e) {
      const p=this.pending.get(id);if (p) { clearTimeout(p.timer);p.reject(e instanceof GatewayError ? e : new DeliveryError(p.sent ? "unconfirmed" : "failed"));this.pending.delete(id); }
      this.unavailable(peer);
    }
    return result;
  }
  unavailable(peer:string) {
    for (const [id,p] of this.pending) if (p.peer === peer) { clearTimeout(p.timer);p.reject(new DeliveryError(p.sent ? "unconfirmed" : "failed"));this.pending.delete(id); }
    for (const [id,s] of this.sessions) if (s.peer === peer) {
      for(const credit of s.credits.values()){clearTimeout(credit.timer);credit.reject(new Error("Peer disconnected"));}
      s.credits.clear();
      s.reject(new Error("Peer disconnected"));this.sessions.delete(id);
      for (const key of this.streams.keys()) if (key.startsWith(`${id}/`)) this.streams.delete(key);
    }
    this.preferred.delete(peer);
  }
  clear() {
    this.generation++;
    for (const p of this.pending.values()) { clearTimeout(p.timer);p.reject(new DeliveryError(p.sent ? "unconfirmed" : "failed")); }
    for (const s of this.sessions.values()) {
      for(const credit of s.credits.values()){clearTimeout(credit.timer);credit.reject(new Error("Connection closed"));}
      s.credits.clear();s.reject(new Error("Connection closed"));
    }
    this.pending.clear();this.sessions.clear();this.preferred.clear();this.streams.clear();
  }
}
