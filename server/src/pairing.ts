import {randomUUID} from "node:crypto";
import {z} from "zod";
import {audit,setting,transaction,type DB} from "./database.js";
import {canonical} from "./wire.js";
import {capsSchema,sha256} from "./protocol.js";
import {verifyPacket,nonce} from "./signing.js";
import {GatewayError} from "./errors.js";

const encoded=z.string().regex(/^[A-Za-z0-9_-]+$/);
const requestSchema=z.object({
  protocol:z.literal(4),requestId:z.uuid(),name:z.string().trim().min(1).max(80),
  publicKey:encoded.max(100),capabilities:capsSchema,scope:z.enum(["device","lan-test"]),
  commitment:z.string().regex(/^[a-f0-9]{64}$/),signature:encoded.length(86),
}).strict();
type Signed=Record<string,unknown>;
type Pending={request:string;offer:Signed;expires:number;answer?:Signed;confirmation?:string};

/** No invitation secret or automatic authority. Nonce commitment prevents a
 * substituted gateway choosing its transcript after learning the device nonce.
 * Human verification in the trusted administrator UI is still mandatory. */
export class AddressPairing {
  private pending=new Map<string,Pending>();
  private window=0;
  private requests=0;
  constructor(private db:DB,private gatewayPublicKey:string,
    private signed:(context:string,body:Signed)=>Signed,private testMessenger=false) {}
  request(input:unknown) {
    if(!setting(this.db,"password_hash"))throw new GatewayError(409,"Configure household first");
    const {signature,...body}=requestSchema.parse(input);
    if(body.scope==="lan-test"&&!this.testMessenger)throw new GatewayError(403,"TEST_MESSENGER_DISABLED");
    if(!verifyPacket(body.publicKey,"intercom-v4/pairing-request",body,signature))throw new GatewayError(401,"PAIRING_PROOF_REJECTED");
    const now=Date.now();
    for(const [id,p] of this.pending)if(p.expires<=now)this.pending.delete(id);
    const request=canonical(body),old=this.pending.get(body.requestId);
    if(old){if(old.request!==request)throw new GatewayError(409,"PAIRING_REQUEST_CONFLICT");return old.offer;}
    if(this.window<=now){this.window=now+60000;this.requests=0;}
    if(this.pending.size>=100||this.requests>=20)throw new GatewayError(429,"PAIRING_LIMIT");
    if(this.db.prepare("SELECT 1 FROM devices WHERE public_key=?").get(body.publicKey))throw new GatewayError(409,"KEY_ALREADY_ENROLLED_CREATE_NEW_IDENTITY");
    const expiresAt=now+600000;
    const offer=this.signed("intercom-v4/pairing-offer",{
      protocol:4,pairingId:randomUUID(),gatewayId:setting(this.db,"network_id"),gatewayPublicKey:this.gatewayPublicKey,
      request:body,serverNonce:nonce(),expiresAt,
    });
    this.pending.set(body.requestId,{request,offer,expires:expiresAt});this.requests++;
    return offer;
  }
  confirm(input:unknown) {
    const {signature,...body}=z.object({pairingId:z.uuid(),offerHash:z.string().regex(/^[a-f0-9]{64}$/),
      clientNonce:encoded.length(43),signature:encoded.length(86)}).strict().parse(input);
    const p=Array.from(this.pending.values()).find(p=>p.offer.pairingId===body.pairingId);
    if(!p||p.expires<=Date.now())throw new GatewayError(403,"PAIRING_EXPIRED");
    const request=p.offer.request as z.infer<typeof requestSchema>;
    if(!verifyPacket(request.publicKey,"intercom-v4/pairing-confirm",body,signature)||
      body.offerHash!==sha256(canonical(p.offer))||
      Buffer.from(body.clientNonce,"base64url").length!==32||Buffer.from(body.clientNonce,"base64url").toString("base64url")!==body.clientNonce||
      request.commitment!==sha256(canonical(["intercom-v4/pairing-commitment",body.clientNonce])))throw new GatewayError(401,"PAIRING_PROOF_REJECTED");
    const confirmation=canonical(body);
    if(p.answer){
      if(p.confirmation!==confirmation)throw new GatewayError(409,"PAIRING_REQUEST_CONFLICT");
      return p.answer; // Exact retry returns the same code, never another attempt.
    }
    if(request.scope==="lan-test"&&!this.testMessenger)throw new GatewayError(403,"TEST_MESSENGER_DISABLED");
    // Every code input, including the final enrollment ID, is fixed in the
    // signed offer BEFORE the client reveals its nonce. A fresh ID here would
    // let a substituted gateway grind a matching six-digit code after reveal.
    const id=p.offer.pairingId as string;
    const transcript={protocol:4,enrollmentId:id,gatewayId:p.offer.gatewayId,gatewayPublicKey:this.gatewayPublicKey,
      offer:p.offer,clientNonce:body.clientNonce,expiresAt:p.expires};
    const hash=sha256(canonical(transcript)),code=String(Number.parseInt(hash.slice(0,12),16)%1000000).padStart(6,"0");
    const answer=this.signed("intercom-v4/pairing-answer",{...transcript,code});
    transaction(this.db,()=>{
      // Reuse the existing pending-enrollment schema; no database replacement or
      // migration. This marker cannot match digest(invitationSecret).
      this.db.prepare("DELETE FROM enrollments WHERE approved_at IS NULL AND expires_at<=?").run(Date.now());
      this.db.prepare("DELETE FROM invites WHERE expires_at<=? AND id NOT IN (SELECT invite_id FROM enrollments)").run(Date.now());
      if(Number(this.db.prepare("SELECT count(*) AS n FROM enrollments WHERE approved_at IS NULL AND expires_at>?").get(Date.now())!.n)>=100)
        throw new GatewayError(429,"ENROLLMENT_LIMIT");
      const invite=randomUUID();
      this.db.prepare("INSERT INTO invites VALUES (?,?,?, ?,?,NULL)").run(invite,"pairing:"+id,p.expires,Date.now(),request.scope);
      this.db.prepare("INSERT INTO enrollments VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL)")
        .run(id,invite,request.name,request.publicKey,canonical(request.capabilities),null,hash,code,p.expires);
      audit(this.db,"device","device.pairing_requested",{enrollmentId:id,name:request.name,scope:request.scope});
    });
    p.answer=answer;p.confirmation=confirmation;
    return answer;
  }
  checkCode(id:string,expected:string,entered:string) {
    // Persist failed attempts as security events, so restarting the gateway
    // cannot reset the limit. No code value is written to the audit log.
    const count=Number(this.db.prepare(`SELECT count(*) AS n FROM audit
      WHERE action='device.pairing_code_failed' AND json_extract(details,'$.enrollmentId')=?`).get(id)!.n);
    if(count>=5)throw new GatewayError(429,"PAIRING_CODE_ATTEMPTS_EXHAUSTED");
    if(expected!==entered){
      audit(this.db,"admin","device.pairing_code_failed",{enrollmentId:id});
      throw new GatewayError(403,"ENROLLMENT_CONFIRMATION_REJECTED");
    }
  }
}
