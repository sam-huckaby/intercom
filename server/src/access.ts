import { Router } from "express";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { audit,setting,transaction,type DB } from "./database.js";
import { digest,secret } from "./security.js";
import { canonical } from "./wire.js";
import { gatewayKey,keyFingerprint,nonce,signPacket,verifyPacket } from "./signing.js";
import { GatewayError,operationFailure } from "./errors.js";
import { capsSchema,sha256 } from "./protocol.js";
import { cardSchema,verifyDual,fingerprint } from "./live/crypto.js";
import type { DeviceService } from "./devices.js";
import type { Federation } from "./federation.js";
import {AddressPairing} from "./pairing.js";

const uuid=z.uuid(),encoded=z.string().regex(/^[A-Za-z0-9_-]+$/);
const publicKey=encoded.max(100);
const signature=encoded.length(86);
const requestSchema=z.object({
  protocol:z.literal(4),sessionId:uuid,sequence:z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
  requestId:uuid,operation:z.string().min(1).max(80),body:z.record(z.string(),z.unknown()),signature,
}).strict();
type Session={ deviceId:string;publicKey:string;expiresAt:number;confirmed:boolean;sequence:number;responseSequence:number;pending:number;transcript:unknown };

export class DeviceAccess {
  private sessions=new Map<string,Session>();
  private inFlight=0;
  private key;
  private pairing;
  constructor(private db:DB,private devices:DeviceService,private federation:Federation,private config:{origin?:string;testMessenger?:boolean}={}) {
    this.key=gatewayKey(db);
    this.pairing=new AddressPairing(db,this.key.publicKey,(context,body)=>this.signed(context,body),!!config.testMessenger);
  }
  private signed(context:string,body:Record<string,unknown>) { return {...body,signature:signPacket(this.key,context,body)}; }
  private active(id:string) {
    const row=this.db.prepare("SELECT * FROM devices WHERE id=? AND revoked_at IS NULL").get(id);
    if (!row || row.scope==="admin" || row.scope==="lan-test" && !this.config.testMessenger) throw new GatewayError(401,"DEVICE_REVOKED_OR_UNKNOWN");return row;
  }
  private collect() {
    for (const [id,s] of this.sessions) if (s.expiresAt<=Date.now()) this.sessions.delete(id);
    if (this.sessions.size>=256) throw new GatewayError(429,"SESSION_LIMIT");
  }
  revoke(id:string) { for (const [key,s] of this.sessions) if (s.deviceId===id) this.sessions.delete(key); }
  adminRouter() {
    const r=Router();
    r.post("/invitations",async (req,res) => {
      if (!setting(this.db,"password_hash")) throw new GatewayError(409,"Configure household first");
      const b=z.object({scope:z.enum(["device","phone","lan-test"]).default("device"),membershipId:uuid.optional()}).strict().parse(req.body);
      if (b.scope==="lan-test" && !this.config.testMessenger) throw new GatewayError(403,"TEST_MESSENGER_DISABLED");
      if (b.scope==="phone" && !b.membershipId) throw new GatewayError(400,"Phone requires a relay membership");
      if(b.scope!=="phone" && b.membershipId) throw new GatewayError(400,"Relay membership is only for phone enrollment");
      const m=b.membershipId ? this.federation.member(b.membershipId) : undefined;
      if(m && !m.enabled) throw new GatewayError(409,"Enable the relay membership first");
      const id=randomUUID(),token=secret(),expiresAt=Date.now()+600000;
      transaction(this.db,() => {
        this.db.prepare("DELETE FROM enrollments WHERE expires_at<? AND approved_at IS NULL").run(Date.now());
        this.db.prepare("DELETE FROM invites WHERE expires_at<? AND id NOT IN(SELECT invite_id FROM enrollments)").run(Date.now());
        if (Number(this.db.prepare("SELECT count(*) AS n FROM invites WHERE expires_at>?").get(Date.now())!.n)>=100) throw new GatewayError(429,"INVITATION_LIMIT");
        this.db.prepare("INSERT INTO invites VALUES (?,?,?,NULL,?,?)").run(id,digest(token),expiresAt,b.scope,b.membershipId ?? null);
        audit(this.db,"admin","device.invitation_created",{id,scope:b.scope});
      });
      res.status(201).json({
        protocol:4,invitationId:id,secret:token,expiresAt,gatewayId:setting(this.db,"network_id"),
        gatewayPublicKey:this.key.publicKey,gatewayKeyFingerprint:keyFingerprint(this.key.publicKey),
        lanUrl:this.config.origin ?? `${req.protocol}://${req.get("host")}`,
        scope:b.scope,...(m ? {relay:{url:m.origin,membershipId:m.id,gatewayCard:JSON.parse(m.identity).card,gatewayFingerprint:await fingerprint(JSON.parse(m.identity).card),
          grant:await this.federation.phoneInvitation(m.id,id,expiresAt,token)}} : {}),
      });
    });
    r.get("/enrollments",(_req,res) => res.json(this.db.prepare(`SELECT e.id,e.name,
      CASE WHEN i.token_hash LIKE 'pairing:%' THEN NULL ELSE e.code END AS code,
      CASE WHEN i.token_hash LIKE 'pairing:%' THEN 'address' ELSE 'invitation' END AS method,
      e.expires_at,e.approved_at,e.device_id,i.scope FROM enrollments e JOIN invites i ON i.id=e.invite_id WHERE e.expires_at>? ORDER BY e.rowid`).all(Date.now())));
    r.delete("/enrollments/:id",(req,res)=>{
      const id=uuid.parse(req.params.id);
      transaction(this.db,()=>{
        const result=this.db.prepare("DELETE FROM enrollments WHERE id=? AND approved_at IS NULL").run(id);
        if(!result.changes)throw new GatewayError(404,"PENDING_ENROLLMENT_NOT_FOUND");
        audit(this.db,"admin","device.enrollment_rejected",{enrollmentId:id});
      });
      res.json({ok:true});
    });
    r.post("/enrollments/:id/approve",async (req,res) => {
      const b=z.object({code:z.string().regex(/^\d{6}$/),deviceIds:z.array(uuid).max(100).default([])}).strict().parse(req.body),id=uuid.parse(req.params.id);
      const e=this.db.prepare(`SELECT e.*,i.scope,i.membership_id FROM enrollments e JOIN invites i ON i.id=e.invite_id WHERE e.id=? AND e.expires_at>? AND e.approved_at IS NULL`).get(id,Date.now());
      if (!e) throw new GatewayError(403,"ENROLLMENT_CONFIRMATION_REJECTED");
      this.pairing.checkCode(id,e.code as string,b.code);
      if(e.scope!=="phone" && b.deviceIds.length) throw new GatewayError(400,"PHONE_SHARING_ONLY");
      for(const localId of b.deviceIds) if(!this.db.prepare("SELECT 1 FROM devices WHERE id=? AND revoked_at IS NULL AND scope='device'").get(localId)) throw new GatewayError(400,"Select active local devices, not test or phone gateways");
      if(this.db.prepare("SELECT 1 FROM devices WHERE public_key=?").get(e.public_key)) throw new GatewayError(409,"KEY_ALREADY_ENROLLED_CREATE_NEW_IDENTITY");
      // Phone enrollment is delegated using only its own card, never a household enrollment secret.
      if (e.scope==="phone") await this.federation.enrollPhone(e.membership_id as string,cardSchema.parse(JSON.parse(e.relay_card as string)),id);
      const deviceId=randomUUID();
      transaction(this.db,() => {
        if (!this.db.prepare("SELECT 1 FROM enrollments WHERE id=? AND approved_at IS NULL AND expires_at>?").get(id,Date.now())) throw new GatewayError(409,"ENROLLMENT_EXPIRED");
        this.db.prepare("INSERT INTO devices(id,name,public_key,capabilities,scope,created_at) VALUES (?,?,?,?,?,?)").run(deviceId,e.name,e.public_key,e.capabilities,e.scope,Date.now());
        this.db.prepare("UPDATE enrollments SET approved_at=?,device_id=? WHERE id=?").run(Date.now(),deviceId,id);
        for(const localId of new Set(b.deviceIds)) for(const [from,to] of [[localId,deviceId],[deviceId,localId]]) {
          this.db.prepare("INSERT INTO permissions VALUES (?,?,1)").run(from,to);
          this.db.prepare("INSERT INTO visibility VALUES (?,?,1)").run(from,to);
        }
        if (e.scope==="phone") this.federation.approvePhone(e.membership_id as string,cardSchema.parse(JSON.parse(e.relay_card as string)),deviceId);
        audit(this.db,"admin","device.approved",{deviceId,enrollmentId:id});
      });
      res.json({deviceId});
    });
    return r;
  }
  async enroll(input:unknown,relayContext?:{membershipId:string;publicId:string}) {
      const b=z.object({
        invitationId:uuid,secret:encoded.min(32).max(200),name:z.string().trim().min(1).max(80),
        publicKey,capabilities:capsSchema,clientNonce:encoded.length(43),relayCard:cardSchema.optional(),
        relayProof:z.object({ed:encoded.max(100),pq:encoded.max(5000)}).strict().optional(),signature,
      }).strict().parse(input);
      const {signature:sig,...unsigned}=b;
      if (!verifyPacket(b.publicKey,"intercom-v4/enrollment",unsigned,sig)) throw new GatewayError(401,"ENROLLMENT_PROOF_REJECTED");
      const invite=this.db.prepare("SELECT * FROM invites WHERE id=? AND token_hash=? AND used_at IS NULL AND expires_at>?").get(b.invitationId,digest(b.secret),Date.now());
      if (!invite || (invite.scope==="phone" && !b.relayCard) || (invite.scope!=="phone" && b.relayCard)) throw new GatewayError(403,"INVITATION_REJECTED");
      if(relayContext && (invite.scope!=="phone" || invite.membership_id!==relayContext.membershipId || b.relayCard?.id!==relayContext.publicId)) throw new GatewayError(403,"INVITATION_SCOPE_REJECTED");
      if(b.relayCard) {
        const {relayProof,...proofBody}=unsigned;
        if(!relayProof || !await verifyDual(b.relayCard,canonical(["intercom-v4/enrollment-relay",proofBody]),relayProof)) throw new GatewayError(401,"RELAY_KEY_PROOF_REJECTED");
      } else if(b.relayProof) throw new GatewayError(400,"UNEXPECTED_RELAY_PROOF");
      const id=randomUUID(),serverNonce=nonce(),expiresAt=Math.min(Number(invite.expires_at),Date.now()+600000);
      const transcript={protocol:4,enrollmentId:id,gatewayId:setting(this.db,"network_id"),gatewayPublicKey:this.key.publicKey,request:unsigned,serverNonce,expiresAt};
      const code=String(Number.parseInt(sha256(canonical(transcript)).slice(0,12),16)%1000000).padStart(6,"0");
      transaction(this.db,() => {
        const used=this.db.prepare("UPDATE invites SET used_at=? WHERE id=? AND used_at IS NULL AND expires_at>?").run(Date.now(),b.invitationId,Date.now());
        if (!used.changes) throw new GatewayError(403,"INVITATION_REJECTED");
        this.db.prepare("INSERT INTO enrollments VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL)").run(id,b.invitationId,b.name,b.publicKey,canonical(b.capabilities),b.relayCard ? canonical(b.relayCard) : null,sha256(canonical(transcript)),code,expiresAt);
      });
      return this.signed("intercom-v4/enrollment-answer",{...transcript,code});
  }
  router() {
    const r=Router();
    r.post("/pairing/request",(req,res)=>res.status(202).json(this.pairing.request(req.body)));
    r.post("/pairing/confirm",(req,res)=>res.status(202).json(this.pairing.confirm(req.body)));
    r.post("/invitation",async(req,res)=>{
      const b=z.object({invitationId:uuid,secret:encoded.min(32).max(200)}).strict().parse(req.body);
      const invite=this.db.prepare("SELECT * FROM invites WHERE id=? AND token_hash=? AND used_at IS NULL AND expires_at>?").get(b.invitationId,digest(b.secret),Date.now());
      if(!invite) throw new GatewayError(403,"INVITATION_REJECTED");
      const m=invite.membership_id ? this.federation.member(invite.membership_id as string) : undefined;
      res.json(this.signed("intercom-v4/invitation",{...b,protocol:4,scope:invite.scope,expiresAt:invite.expires_at,gatewayId:setting(this.db,"network_id"),
        gatewayPublicKey:this.key.publicKey,gatewayKeyFingerprint:keyFingerprint(this.key.publicKey),
        ...(m ? {relay:{url:m.origin,membershipId:m.id,gatewayCard:JSON.parse(m.identity).card,
          grant:await this.federation.phoneInvitation(m.id,b.invitationId,Number(invite.expires_at),b.secret)}} : {})}));
    });
    r.post("/enroll",async (req,res) => res.status(202).json(await this.enroll(req.body)));
    // Signed status requests prove ownership; no enrollment/session bearer credentials.
    r.post("/enrollment-status",(req,res) => {
      const b=z.object({enrollmentId:uuid,challenge:encoded.length(43),signature}).strict().parse(req.body);
      const e=this.db.prepare("SELECT * FROM enrollments WHERE id=? AND expires_at>?").get(b.enrollmentId,Date.now());
      const {signature:sig,...unsigned}=b;
      if (!e || !verifyPacket(e.public_key as string,"intercom-v4/enrollment-status",unsigned,sig)) throw new GatewayError(401,"ENROLLMENT_PROOF_REJECTED");
      res.json(this.signed("intercom-v4/enrollment-status-answer",{...unsigned,approved:!!e.approved_at,deviceId:e.device_id}));
    });
    r.post("/session/challenge",(req,res) => {
      const b=z.object({deviceId:uuid,challenge:encoded.length(43)}).strict().parse(req.body),d=this.active(b.deviceId);
      this.collect();
      const sessionId=randomUUID(),expiresAt=Date.now()+30000;
      const transcript={protocol:4,suite:"Ed25519",transport:"lan",sessionId,deviceId:b.deviceId,gatewayId:setting(this.db,"network_id"),
        deviceKeyFingerprint:keyFingerprint(d.public_key as string),gatewayKeyFingerprint:keyFingerprint(this.key.publicKey),
        clientChallenge:b.challenge,serverChallenge:nonce(),expiresAt};
      this.sessions.set(sessionId,{deviceId:b.deviceId,publicKey:d.public_key as string,expiresAt,confirmed:false,sequence:0,responseSequence:0,pending:0,transcript});
      res.json(this.signed("intercom-v4/handshake-answer",transcript));
    });
    r.post("/session/confirm",(req,res) => {
      const b=z.object({sessionId:uuid,signature}).strict().parse(req.body),s=this.sessions.get(b.sessionId);
      if (!s || s.confirmed || s.expiresAt<=Date.now()) throw new GatewayError(401,"SESSION_REJECTED");
      this.active(s.deviceId);
      if (!verifyPacket(s.publicKey,"intercom-v4/handshake-confirm",s.transcript,b.signature)) throw new GatewayError(401,"SESSION_REJECTED");
      s.confirmed=true;s.expiresAt=Date.now()+900000;
      this.db.prepare("UPDATE devices SET last_seen_at=? WHERE id=?").run(Date.now(),s.deviceId);
      res.json(this.signed("intercom-v4/session-ready",{protocol:4,sessionId:b.sessionId,expiresAt:s.expiresAt}));
    });
    r.post("/rpc",async (req,res) => {
      const b=requestSchema.parse(req.body),s=this.sessions.get(b.sessionId),{signature:sig,...unsigned}=b;
      if (!s || !s.confirmed || s.expiresAt<=Date.now()) throw new GatewayError(401,"SESSION_REJECTED");
      this.active(s.deviceId);
      if (b.sequence<=s.sequence || !verifyPacket(s.publicKey,"intercom-v4/request",unsigned,sig)) throw new GatewayError(401,"REQUEST_PROOF_OR_REPLAY_REJECTED");
      s.sequence=b.sequence; // Consume before awaiting dispatch. Replays cannot race a live operation.
      if(this.inFlight>=64 || s.pending>=4) throw new GatewayError(429,"RPC_CONCURRENCY_LIMIT");
      this.inFlight++;s.pending++;
      let result:Record<string,unknown>;
      const controller=new AbortController(),abort=()=>controller.abort();
      res.once("close",abort);
      try { result={ok:true,result:await this.devices.rpc(s.deviceId,b.operation,b.body,{signal:controller.signal,deadline:s.expiresAt})}; }
      catch(error) {
        result={ok:false,error:operationFailure(error)};
      }
      finally {res.off("close",abort);this.inFlight--;s.pending--;}
      res.json(this.signed("intercom-v4/response",{protocol:4,sessionId:b.sessionId,sequence:++s.responseSequence,requestId:b.requestId,...result}));
    });
    return r;
  }
}
