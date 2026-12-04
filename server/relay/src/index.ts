import { DurableObject } from "cloudflare:workers";
import { z } from "zod";
import { timingSafeEqual,createHash } from "node:crypto";
import { cardSchema,verifyDual } from "../../src/live/crypto.js";
import { canonical,strictJson } from "../../src/wire.js";

declare global { interface Env { ENROLLMENT_CODE:string } }
const hash=(s:string) => createHash("sha256").update(s).digest("hex");
const token=() => { const b=crypto.getRandomValues(new Uint8Array(32));return Array.from(b,n => n.toString(16).padStart(2,"0")).join(""); };
const signature=z.object({ ed:z.string().max(100),pq:z.string().max(5000) }).strict();
const grantSchema=z.object({sponsor:z.uuid(),invitationId:z.uuid(),expiresAt:z.number().int(),signature}).strict();
const auth=z.object({ id:z.uuid(),time:z.number().int(),nonce:z.uuid(),signature }).strict();
type Attachment={ id:string;sponsor:string|null;expires:number|null;window:number;frames:number;bytes:number };
class Failure extends Error { constructor(public status:number,message:string) { super(message); } }
const json=(value:unknown,status=200) => Response.json(value,{ status,headers:{ "Cache-Control":"no-store" } });
async function body(request:Request) {
  if (!request.body) return {};
  const reader=request.body.getReader(),parts:Uint8Array[]=[];let size=0;
  for (;;) {
    const r=await reader.read();if (r.done) break;
    size+=r.value.length;if (size>32000) { await reader.cancel();throw new Failure(413,"Request too large"); }
    parts.push(r.value);
  }
  return strictJson(new TextDecoder("utf-8",{fatal:true,ignoreBOM:false}).decode(Buffer.concat(parts)));
}
/** One bounded, independent friend group. Gateways only. No payload persistence. */
export class Switchboard extends DurableObject<Env> {
  constructor(ctx:DurableObjectState,env:Env) {
    super(ctx,env);
    ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS members(id TEXT PRIMARY KEY,alias TEXT UNIQUE NOT NULL,card TEXT NOT NULL,sponsor TEXT,expires INTEGER);
      CREATE TABLE IF NOT EXISTS invitations(id TEXT PRIMARY KEY,expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS phone_grants(id TEXT PRIMARY KEY,sponsor TEXT NOT NULL,secret_hash TEXT NOT NULL,grant_json TEXT NOT NULL,expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS nonces(id TEXT PRIMARY KEY,expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS tickets(hash TEXT PRIMARY KEY,attachment TEXT NOT NULL,expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS limits(id TEXT PRIMARY KEY,count INTEGER NOT NULL,expires INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS nonces_expiry ON nonces(expires);
      CREATE INDEX IF NOT EXISTS tickets_expiry ON tickets(expires);
    `);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping","pong"));
  }
  private limit(id:string,max:number,ms:number) {
    const now=Date.now(),row=this.ctx.storage.sql.exec<{ count:number;expires:number }>("SELECT count,expires FROM limits WHERE id=?",id).toArray()[0];
    if (row && row.expires>now && row.count>=max) throw new Failure(429,"Too many attempts");
    this.ctx.storage.sql.exec("INSERT INTO limits VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET count=excluded.count,expires=excluded.expires",id,row && row.expires>now ? row.count+1 : 1,row && row.expires>now ? row.expires : now+ms);
  }
  private nonce(id:string,time:number) {
    if (Math.abs(Date.now()-time)>30000) throw new Failure(401,"Expired proof");
    this.ctx.storage.sql.exec("DELETE FROM nonces WHERE expires<?",Date.now());
    if (this.ctx.storage.sql.exec("SELECT 1 FROM nonces WHERE id=?",id).toArray().length) throw new Failure(409,"Replayed proof");
    this.ctx.storage.sql.exec("INSERT INTO nonces VALUES (?,?)",id,Date.now()+60000);
  }
  async fetch(request:Request):Promise<Response> {
    try {
      const url=new URL(request.url),path=url.pathname;
      if (request.headers.get("Origin") && request.headers.get("Origin")!==url.origin) throw new Failure(403,"Origin not allowed");
      if (request.method==="POST") {
        if (request.headers.get("X-Intercom-Request")!=="4" || !request.headers.get("Content-Type")?.startsWith("application/json")) throw new Failure(403,"Protocol headers required");
        // Fixed-cardinality anonymous buckets: arbitrary IDs/IPs cannot grow SQL.
        this.limit("daily-auth",5000,86400000);
        const slot=Number.parseInt(hash(request.headers.get("CF-Connecting-IP") ?? "local").slice(0,2),16)%128;
        this.limit("anonymous:"+slot,40,60000);this.limit("global-auth",300,60000);
      }
      if(path==="/v4/phone/invitation" && request.method==="POST") {
        const input=z.object({invitationId:z.uuid(),secret:z.string().min(32).max(200)}).strict().parse(await body(request));
        const grant=this.ctx.storage.sql.exec<{grant_json:string;secret_hash:string;sponsor:string}>("SELECT grant_json,secret_hash,sponsor FROM phone_grants WHERE id=? AND expires>?",input.invitationId,Date.now()).toArray()[0];
        if(!grant || !timingSafeEqual(Buffer.from(grant.secret_hash),Buffer.from(hash(input.secret)))) throw new Failure(403,"Invitation rejected");
        const sponsor=this.ctx.storage.sql.exec<{card:string}>("SELECT card FROM members WHERE id=?",grant.sponsor).toArray()[0];
        if(!sponsor) throw new Failure(404,"Sponsor unavailable");
        return json({grant:JSON.parse(grant.grant_json),gatewayCard:JSON.parse(sponsor.card)});
      }
      if(path==="/v4/phone/enroll" && request.method==="POST") {
        this.ctx.storage.sql.exec("DELETE FROM members WHERE expires IS NOT NULL AND expires<?",Date.now());
        const input=z.object({
          card:cardSchema,time:z.number().int(),nonce:z.uuid(),signature,
          grant:grantSchema,
        }).strict().parse(await body(request));
        const {signature:grantSignature,...grant}=input.grant;
        const sponsor=this.ctx.storage.sql.exec<{card:string;sponsor:string|null}>("SELECT card,sponsor FROM members WHERE id=?",grant.sponsor).toArray()[0];
        if(!sponsor || sponsor.sponsor || grant.expiresAt<=Date.now() || grant.expiresAt>Date.now()+600000) throw new Failure(403,"Invitation rejected");
        if(!await verifyDual(cardSchema.parse(JSON.parse(sponsor.card)),canonical(["intercom-v4/phone-invitation",url.origin,grant]),grantSignature) ||
          !await verifyDual(input.card,canonical(["intercom-v4/phone-enroll",url.origin,input.card,grant,input.time,input.nonce]),input.signature)) throw new Failure(401,"Phone proof rejected");
        this.ctx.storage.sql.exec("DELETE FROM invitations WHERE expires<?",Date.now());
        if(this.ctx.storage.sql.exec("SELECT 1 FROM invitations WHERE id=?",grant.invitationId).toArray().length ||
          this.ctx.storage.sql.exec("SELECT 1 FROM members WHERE id=?",input.card.id).toArray().length) throw new Failure(409,"Invitation already used");
        if(this.ctx.storage.sql.exec<{n:number}>("SELECT count(*) AS n FROM members").one().n>=50) throw new Failure(429,"Group full");
        this.ctx.storage.transactionSync(()=>{
          this.nonce(input.nonce,input.time);
          this.ctx.storage.sql.exec("INSERT INTO invitations VALUES (?,?)",grant.invitationId,grant.expiresAt);
          this.ctx.storage.sql.exec("INSERT INTO members VALUES (?,?,?,?,?)",input.card.id,"phone-"+input.card.id,input.card ? JSON.stringify(input.card) : "",grant.sponsor,grant.expiresAt);
        });return json({ok:true});
      }
      if(path==="/v4/phone/control" && request.method==="POST") {
        const input=z.object({id:z.uuid(),time:z.number().int(),nonce:z.uuid(),operation:z.enum(["invite","register","lookup","revoke"]),body:z.record(z.string(),z.unknown()),signature}).strict().parse(await body(request));
        const sponsor=this.ctx.storage.sql.exec<{card:string;sponsor:string|null}>("SELECT card,sponsor FROM members WHERE id=?",input.id).toArray()[0];
        const {signature:sig,...unsigned}=input;
        if(!sponsor || sponsor.sponsor || !await verifyDual(cardSchema.parse(JSON.parse(sponsor.card)),canonical(["intercom-v4/phone-control",url.origin,unsigned]),sig)) throw new Failure(401,"Sponsor proof rejected");
        this.nonce(input.nonce,input.time);
        if(input.operation==="invite") {
          const b=z.object({invitationId:z.uuid(),expiresAt:z.number().int(),secretHash:z.string().regex(/^[0-9a-f]{64}$/),grant:grantSchema}).strict().parse(input.body);
          const {signature:grantSignature,...grant}=b.grant;
          if(grant.sponsor!==input.id || grant.invitationId!==b.invitationId || grant.expiresAt!==b.expiresAt ||
            !await verifyDual(cardSchema.parse(JSON.parse(sponsor.card)),canonical(["intercom-v4/phone-invitation",url.origin,grant]),grantSignature)) throw new Failure(403,"Invalid sponsorship grant");
          this.ctx.storage.sql.exec("DELETE FROM phone_grants WHERE expires<?",Date.now());
          if(b.expiresAt<=Date.now() || b.expiresAt>Date.now()+600000) throw new Failure(400,"Invitation expiry invalid");
          if(this.ctx.storage.sql.exec<{n:number}>("SELECT count(*) AS n FROM phone_grants").one().n>=100) throw new Failure(429,"Invitation limit");
          this.ctx.storage.sql.exec("INSERT INTO phone_grants VALUES (?,?,?,?,?) ON CONFLICT(id) DO NOTHING",b.invitationId,input.id,b.secretHash,JSON.stringify(b.grant),b.expiresAt);
          return json({ok:true});
        }
        if(input.operation==="register") {
          const b=z.object({card:cardSchema,enrollmentId:z.uuid()}).strict().parse(input.body);
          const existing=this.ctx.storage.sql.exec<{card:string;sponsor:string|null}>("SELECT card,sponsor FROM members WHERE id=?",b.card.id).toArray()[0];
          if(existing && (existing.sponsor!==input.id || existing.card!==JSON.stringify(b.card))) throw new Failure(409,"Phone identity conflict");
          if(!existing && this.ctx.storage.sql.exec<{n:number}>("SELECT count(*) AS n FROM members").one().n>=50) throw new Failure(429,"Group full");
          this.ctx.storage.sql.exec("INSERT INTO members VALUES (?,?,?,?,NULL) ON CONFLICT(id) DO UPDATE SET expires=NULL",b.card.id,"phone-"+b.card.id,JSON.stringify(b.card),input.id);
          if(existing) for(const ws of this.ctx.getWebSockets("gateway:"+b.card.id)) {
            const attachment=ws.deserializeAttachment() as Attachment;
            ws.serializeAttachment({...attachment,expires:null});
          }
          return json({ok:true});
        }
        const b=z.object({target:z.uuid()}).strict().parse(input.body);
        const child=this.ctx.storage.sql.exec<{card:string;expires:number|null}>("SELECT card,expires FROM members WHERE id=? AND sponsor=?",b.target,input.id).toArray()[0];
        if(!child || child.expires!==null && child.expires<=Date.now()) throw new Failure(404,"Phone unavailable");
        if(input.operation==="lookup") return json({card:JSON.parse(child.card)});
        this.ctx.storage.sql.exec("DELETE FROM members WHERE id=? AND sponsor=?",b.target,input.id);
        for(const ws of this.ctx.getWebSockets("gateway:"+b.target)) ws.close(1008,"Revoked");
        return json({ok:true});
      }
      if (path==="/v4/enroll" && request.method==="POST") {
        this.ctx.storage.sql.exec("DELETE FROM members WHERE expires IS NOT NULL AND expires<?",Date.now());
        const input=z.object({ card:cardSchema,alias:z.string().regex(/^[a-z0-9][a-z0-9-]{2,39}$/),time:z.number().int(),nonce:z.uuid(),signature,enrollmentCode:z.string().min(16).max(500) }).strict().parse(await body(request));
        if (!this.env.ENROLLMENT_CODE || !timingSafeEqual(Buffer.from(hash(input.enrollmentCode)),Buffer.from(hash(this.env.ENROLLMENT_CODE)))) throw new Failure(403,"Enrollment rejected");
        if (!await verifyDual(input.card,canonical(["intercom-enroll-v4",url.origin,input.card,input.alias,input.time,input.nonce]),input.signature)) throw new Failure(401,"Dual signature required");
        const previous=this.ctx.storage.sql.exec<{ card:string }>("SELECT card FROM members WHERE id=?",input.card.id).toArray()[0];
        if (previous && previous.card!==JSON.stringify(input.card)) throw new Failure(409,"Identity replacement forbidden");
        const alias=this.ctx.storage.sql.exec<{ id:string }>("SELECT id FROM members WHERE alias=?",input.alias).toArray()[0];
        if (alias && alias.id!==input.card.id) throw new Failure(409,"Alias unavailable");
        if (!previous && this.ctx.storage.sql.exec<{ n:number }>("SELECT count(*) AS n FROM members").one().n>=50) throw new Failure(429,"Group full");
        this.ctx.storage.transactionSync(() => {
          this.nonce(input.nonce,input.time);
          this.ctx.storage.sql.exec("INSERT OR IGNORE INTO members VALUES (?,?,?,NULL,NULL)",input.card.id,input.alias,JSON.stringify(input.card));
        });
        return json({ ok:true });
      }
      if (path==="/v4/gateway/ticket" && request.method==="POST") {
        const input=auth.parse(await body(request));
        const row=this.ctx.storage.sql.exec<{ card:string;sponsor:string|null;expires:number|null }>("SELECT card,sponsor,expires FROM members WHERE id=?",input.id).toArray()[0];
        if (!row || row.expires!==null && row.expires<=Date.now()) throw new Failure(401,"Gateway proof rejected");
        this.limit("member:"+input.id,30,60000);
        if (!await verifyDual(cardSchema.parse(JSON.parse(row.card)),canonical(["intercom-connect-v4",url.origin,input.id,input.time,input.nonce]),input.signature)) throw new Failure(401,"Gateway proof rejected");
        this.nonce(input.nonce,input.time);
        const value=token();
        this.ctx.storage.sql.exec("DELETE FROM tickets WHERE expires<?",Date.now());
        this.ctx.storage.sql.exec("INSERT INTO tickets VALUES (?,?,?)",hash(value),JSON.stringify({ role:"gateway",id:input.id,sponsor:row.sponsor,expires:row.expires }),Date.now()+30000);
        return json({ ticket:value });
      }
      if (path==="/v4/socket" && request.method==="GET") {
        if (request.headers.get("Upgrade")?.toLowerCase()!=="websocket") throw new Failure(426,"WebSocket required");
        const protocols=request.headers.get("Sec-WebSocket-Protocol")?.split(",").map(s => s.trim()) ?? [];
        const ticket=protocols.find(s => s.startsWith("ticket."))?.slice(7) ?? "";
        const row=this.ctx.storage.sql.exec<{ attachment:string }>("SELECT attachment FROM tickets WHERE hash=? AND expires>?",hash(ticket),Date.now()).toArray()[0];
        if (!row || !protocols.includes("intercom-v4")) throw new Failure(401,"Invalid ticket");
        const attachment=z.object({ role:z.literal("gateway"),id:z.uuid(),sponsor:z.uuid().nullable(),expires:z.number().nullable() }).strict().parse(JSON.parse(row.attachment));
        if(!this.ctx.storage.sql.exec("SELECT 1 FROM members WHERE id=? AND (expires IS NULL OR expires>?)",attachment.id,Date.now()).toArray().length) throw new Failure(401,"Membership expired");
        this.ctx.storage.sql.exec("DELETE FROM tickets WHERE hash=?",hash(ticket));
        for (const old of this.ctx.getWebSockets(`gateway:${attachment.id}`)) old.close(1000,"Replaced");
        const [client,server]=Object.values(new WebSocketPair());
        this.ctx.acceptWebSocket(server,[`gateway:${attachment.id}`]);
        server.serializeAttachment({ id:attachment.id,sponsor:attachment.sponsor,expires:attachment.expires,window:Date.now(),frames:0,bytes:0 } satisfies Attachment);
        return new Response(null,{ status:101,webSocket:client,headers:{ "Sec-WebSocket-Protocol":"intercom-v4" } });
      }
      return json({ error:"Not found" },404);
    } catch(e) { return json({ error:e instanceof Failure ? e.message : "Request rejected" },e instanceof Failure ? e.status : 400); }
  }
  async webSocketMessage(ws:WebSocket,input:string|ArrayBuffer) {
    try {
      const source=ws.deserializeAttachment() as Attachment;
      if (!source?.id || !this.ctx.getWebSockets(`gateway:${source.id}`).includes(ws)) throw new Error("Gateway required");
      if (typeof input!=="string" || input.length>96000 || new TextEncoder().encode(input).length>96000) throw new Error("Frame limit");
      if (!Number.isFinite(source.window) || source.window<Date.now()-60000) { source.window=Date.now();source.frames=0;source.bytes=0; }
      source.frames++;source.bytes+=new TextEncoder().encode(input).length;
      if (source.frames>1200 || source.bytes>64*1024*1024) throw new Error("Traffic limit");
      ws.serializeAttachment(source); // Routing counters only, never content.
      const route=z.object({ type:z.literal("route"),target:z.uuid(),frame:z.unknown() }).strict().parse(strictJson(input));
      if(source.expires!==null && source.expires<=Date.now()) throw new Error("Enrollment expired; reconnect after approval");
      if(source.sponsor && route.target!==source.sponsor) throw new Error("Phone cannot bridge households");
      if (route.target===source.id) throw new Error("Loopback forbidden");
      const target=this.ctx.getWebSockets(`gateway:${route.target}`).find(s => s.readyState===WebSocket.OPEN);
      if (!target) { ws.send(JSON.stringify({ type:"unavailable",peer:route.target }));return; }
      const destination=target.deserializeAttachment() as Attachment;
      if(destination.expires!==null && destination.expires<=Date.now()) {ws.send(JSON.stringify({type:"unavailable",peer:route.target}));return;}
      if(destination.sponsor && destination.sponsor!==source.id) throw new Error("Phone is not shared with this gateway");
      if (target.bufferedAmount>2*1024*1024) { target.close(1013,"Backpressure");ws.send(JSON.stringify({ type:"unavailable",peer:route.target }));return; }
      target.send(JSON.stringify({ type:"route",from:source.id,frame:route.frame }));
    } catch { ws.close(1008,"Invalid route or traffic limit"); }
  }
  async webSocketClose(ws:WebSocket,code:number) {
    ws.close(code>=1000 && code<5000 && ![1004,1005,1006,1015].includes(code) ? code : 1000);
  }
}
export default {
  fetch(request:Request,env:Env):Promise<Response>|Response {
    const path=new URL(request.url).pathname;
    if (path==="/health") return json({ status:"ok",protocol:4,storage:"control-only",clients:"gateway-only" });
    if (path==="/" || path==="/.well-known/intercom") return json({ service:"Intercom",protocol:4,transport:"live-only",gatewaysOnly:true });
    if (!["/v4/enroll","/v4/gateway/ticket","/v4/socket","/v4/phone/enroll","/v4/phone/control","/v4/phone/invitation"].includes(path)) return json({ error:"Not found" },404);
    return env.GROUPS.getByName("group").fetch(request);
  },
} satisfies ExportedHandler<Env>;
