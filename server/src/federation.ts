import { Router,type Response } from "express";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { audit,setting,setSetting,transaction,type DB } from "./database.js";
import { GatewayError,DeliveryError,operationFailure } from "./errors.js";
import { digest,secret } from "./security.js";
import { cardSchema,createIdentity,fingerprint,signDual,type Card,type Identity } from "./live/crypto.js";
import { SecureEndpoint } from "./live/session.js";
import { LiveConnection,post } from "./live/connection.js";
import { remoteMessageSchema,snapshotSchema } from "./protocol.js";
import { sha256 } from "./protocol.js";
import { deliveryPolicy,ensureCapacity } from "./delivery.js";
import { attachmentData } from "./devices.js";
import { canonical } from "./wire.js";
export { boundedBody } from "./live/connection.js";
type Row=Record<string,import("node:sqlite").SQLOutputValue>;
type Membership={ id:string;origin:string;label:string;public_id:string;alias:string;identity:string;enabled:number };
const encode=(v:unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const decode=(s:string) => JSON.parse(Buffer.from(s,"base64url").toString());
const messageColumns="seq,id,peer_id,direction,source_id,destination_id,text,media_type,media_hash,length(media) AS media_bytes,created_at,remote_stored_at,delivered_at,opened_at,outcome,expires_at,canceled_at,purged_at";
export class Federation {
  phoneDispatch?:(deviceId:string,operation:string,body:unknown,deadline:number)=>Promise<unknown>;
  enrollmentDispatch?:(body:unknown,context:{membershipId:string;publicId:string})=>Promise<unknown>;
  private connections=new Map<string,LiveConnection>();
  private endpoints=new Map<string,SecureEndpoint>();
  private attempts=new Set<string>();
  constructor(public db:DB,private options:{ allowHttp?:boolean }={}) {}
  memberships() { return this.db.prepare("SELECT * FROM memberships ORDER BY created_at").all() as unknown as Membership[]; }
  member(id:string) {
    const m=this.db.prepare("SELECT * FROM memberships WHERE id=?").get(id) as unknown as Membership|undefined;
    if (!m) throw new GatewayError(404,"Group membership not found");return m;
  }
  peer(id:string) { return this.db.prepare("SELECT * FROM group_peers WHERE id=?").get(id); }
  alias(membershipId:string,deviceId:string) {
    const device=this.db.prepare("SELECT name FROM devices WHERE id=? AND revoked_at IS NULL AND scope='device'").get(deviceId);
    if (!device) throw new GatewayError(404,"Active device not found");
    const existing=this.db.prepare("SELECT * FROM device_aliases WHERE membership_id=? AND device_id=?").get(membershipId,deviceId);
    if (existing) return existing;
    const publicId=randomUUID();
    this.db.prepare("INSERT INTO device_aliases VALUES (?,?,?,?)").run(membershipId,deviceId,publicId,device.name);
    return { membership_id:membershipId,device_id:deviceId,public_id:publicId,name:device.name };
  }
  private connection(m:Membership) {
    let connection=this.connections.get(m.id);
    if (!connection) {
      const identity=JSON.parse(m.identity) as Identity;
      const endpoint=new SecureEndpoint(m.public_id,identity,async publicId => {
        const peer=this.db.prepare("SELECT card FROM group_peers WHERE membership_id=? AND public_id=? AND approved=1").get(m.id,publicId);
         if(peer) return cardSchema.parse(JSON.parse(peer.card as string));
         // Only this household's short-lived sponsored phones can enroll remotely.
         try { return cardSchema.parse((await this.control(m.id,"lookup",{target:publicId})).card); } catch { return undefined; }
      },(target,frame) => connection!.emit(target,frame),(peer,body,deadline) => this.dispatch(m.id,peer,body,deadline));
      connection=new LiveConnection(m.origin,identity,endpoint);
      this.connections.set(m.id,connection);this.endpoints.set(m.id,endpoint);
    }
    return connection;
  }
  validateUrl(value:string) {
    const u=new URL(value);
    if (u.username || u.password || u.search || u.hash || u.pathname!=="/") throw new GatewayError(400,"Worker URL must be an HTTPS origin");
    if (u.protocol!=="https:" && !(this.options.allowHttp && u.protocol==="http:" && ["127.0.0.1","localhost","[::1]"].includes(u.hostname))) throw new GatewayError(400,"HTTPS is required");
    return u.origin;
  }
  private async control(membershipId:string,operation:string,body:Record<string,unknown>) {
    const m=this.member(membershipId),identity=JSON.parse(m.identity) as Identity;
    const unsigned={id:m.public_id,time:Date.now(),nonce:randomUUID(),operation,body};
    return post(m.origin,"/v4/phone/control",{...unsigned,signature:await signDual(identity,canonical(["intercom-v4/phone-control",m.origin,unsigned]))});
  }
  async phoneInvitation(membershipId:string,invitationId:string,expiresAt:number,token:string) {
    const m=this.member(membershipId),identity=JSON.parse(m.identity) as Identity;
    const grant={sponsor:m.public_id,invitationId,expiresAt};
    const signed={...grant,signature:await signDual(identity,canonical(["intercom-v4/phone-invitation",m.origin,grant]))};
    await this.control(membershipId,"invite",{invitationId,expiresAt,secretHash:digest(token),grant:signed});
    return signed;
  }
  async enrollPhone(membershipId:string,card:Card,enrollmentId:string) {
    await this.control(membershipId,"register",{card,enrollmentId});
  }
  approvePhone(membershipId:string,card:Card,deviceId:string) {
    const m=this.member(membershipId);
    this.db.prepare("INSERT INTO group_peers(id,membership_id,public_id,card,kind,device_id) VALUES (?,?,?,?,'phone',?)")
      .run(randomUUID(),m.id,card.id,JSON.stringify(card),deviceId);
    this.policy(m.id);
  }
  async revokePhone(deviceId:string) {
    let confirmed=true;
    for(const peer of this.db.prepare("SELECT * FROM group_peers WHERE kind='phone' AND device_id=?").all(deviceId)) {
      try {await this.control(peer.membership_id as string,"revoke",{target:peer.public_id});}
      catch {confirmed=false;} // Local authorization is already revoked; explicit retry can clean up relay metadata.
      this.endpoints.get(peer.membership_id as string)?.unavailable(peer.public_id as string);
    }
    return confirmed ? "confirmed" : "unconfirmed";
  }
  private snapshot(peer:Row) {
    const membershipId=peer.membership_id as string;
    const devices=this.db.prepare(`SELECT a.public_id AS id,a.name,s.capabilities FROM group_shares sh
      JOIN devices s ON s.id=sh.device_id JOIN device_aliases a ON a.device_id=s.id AND a.membership_id=?
      WHERE sh.peer_id=? AND s.revoked_at IS NULL`).all(membershipId,peer.id);
    const routes=this.db.prepare(`SELECT r.*,a.public_id FROM group_routes r JOIN group_shares sh
      ON sh.peer_id=r.peer_id AND sh.device_id=r.local_id JOIN device_aliases a ON a.device_id=r.local_id AND a.membership_id=?
      JOIN devices s ON s.id=r.local_id WHERE r.peer_id=? AND s.revoked_at IS NULL`).all(membershipId,peer.id);
    return {
       kind:"policy" as const,version:Number(setting(this.db,`policy_version:${membershipId}`) ?? 0),attachmentBytes:deliveryPolicy(this.db).attachmentBytes,
      devices:devices.map(s => ({ id:s.id as string,name:s.name as string,capabilities:JSON.parse(s.capabilities as string) })),
      routes:routes.map(r => ({ localId:r.public_id as string,remoteId:r.remote_id as string,send:r.send_allowed===1,receive:r.receive_allowed===1 })),
    };
  }
  policy(membershipId?:string) {
    for (const m of this.memberships().filter(m => !membershipId || m.id===membershipId)) {
      const key=`policy_version:${m.id}`;setSetting(this.db,key,String(Number(setting(this.db,key) ?? 0)+1));
    }
  }
  private apply(peer:Row,input:unknown) {
    const snapshot=snapshotSchema.parse(input);
    const latest=this.peer(peer.id as string)!;
    if (snapshot.version<=Number(latest.snapshot_version)) return;
    this.db.prepare("DELETE FROM group_remote_devices WHERE peer_id=?").run(peer.id);
    this.db.prepare("DELETE FROM group_peer_routes WHERE peer_id=?").run(peer.id);
    for (const s of snapshot.devices) this.db.prepare("INSERT INTO group_remote_devices VALUES (?,?,?,?)").run(peer.id,s.id,s.name,JSON.stringify(s.capabilities));
    for (const r of snapshot.routes) this.db.prepare("INSERT INTO group_peer_routes VALUES (?,?,?,?,?)").run(peer.id,r.localId,r.remoteId,Number(r.send),Number(r.receive));
     this.db.prepare("UPDATE group_peers SET snapshot_version=? WHERE id=?").run(snapshot.version,peer.id);
     this.db.prepare("UPDATE group_peers SET attachment_bytes=? WHERE id=?").run(snapshot.attachmentBytes,peer.id);
    audit(this.db,peer.id as string,"household.policy_received",{ version:snapshot.version });
  }
  routeAllowed(peerId:string,localId:string,remoteId:string,direction:"send"|"receive") {
    const peer=this.peer(peerId);if (!peer || peer.kind!=="household" || peer.approved!==1 || !this.member(peer.membership_id as string).enabled) return false;
    const alias=this.db.prepare(`SELECT a.public_id FROM device_aliases a JOIN devices s ON s.id=a.device_id
      JOIN group_shares sh ON sh.device_id=s.id AND sh.peer_id=?
      WHERE a.membership_id=? AND s.id=? AND s.revoked_at IS NULL`).get(peerId,peer.membership_id,localId);
    if (!alias) return false;
    const local=this.db.prepare("SELECT * FROM group_routes WHERE peer_id=? AND local_id=? AND remote_id=?").get(peerId,localId,remoteId);
    const remote=this.db.prepare("SELECT * FROM group_peer_routes WHERE peer_id=? AND local_id=? AND remote_id=?").get(peerId,remoteId,alias.public_id);
    const exists=this.db.prepare("SELECT 1 FROM group_remote_devices WHERE peer_id=? AND id=?").get(peerId,remoteId);
    return !!local && !!remote && !!exists && local[direction==="send" ? "send_allowed" : "receive_allowed"]===1 && remote[direction==="send" ? "receive_allowed" : "send_allowed"]===1;
  }
  private async call(peer:Row,body:unknown,deadline?:number) {
    const m=this.member(peer.membership_id as string),connection=this.connection(m);
    if (!m.enabled || !connection.online) throw new DeliveryError("failed");
    return this.endpoints.get(m.id)!.request(peer.public_id as string,body,deadline);
  }
  private async exchange(peer:Row,deadline?:number) {
    const result=await this.call(peer,{ op:"policy",snapshot:this.snapshot(peer) },deadline);
    transaction(this.db,() => this.apply(peer,result));
  }
  async sync(membershipId?:string) {
    for (const m of this.memberships().filter(m => m.enabled && (!membershipId || m.id===membershipId))) {
      await this.connection(m).connect();
       for (const peer of this.db.prepare("SELECT * FROM group_peers WHERE membership_id=? AND approved=1 AND kind='household'").all(m.id)) {
        try { await this.exchange(peer); } catch { /* Offline peers cannot accept messages. No payload is queued. */ }
      }
    }
  }
  private async dispatch(membershipId:string,publicId:string,input:unknown,deadline:number) {
    if (deadline<=Date.now()) throw new DeliveryError("failed","Live handoff expired");
     const peer=this.db.prepare("SELECT * FROM group_peers WHERE membership_id=? AND public_id=? AND approved=1").get(membershipId,publicId);
     if(!peer) {
       const pending=z.object({op:z.literal("device.enroll"),body:z.unknown()}).strict().parse(input);
       const result=await this.enrollmentDispatch?.(pending.body,{membershipId,publicId});
       if(!result) throw new GatewayError(403,"ENROLLMENT_UNAVAILABLE");return result;
     }
     if(peer.kind==="phone") {
       if(!this.db.prepare("SELECT 1 FROM devices WHERE id=? AND revoked_at IS NULL").get(peer.device_id)) throw new GatewayError(403,"PHONE_REVOKED");
       const request=z.object({protocol:z.literal(4),requestId:z.uuid(),operation:z.string().max(80),body:z.record(z.string(),z.unknown())}).strict().parse(input);
       try {
         return {protocol:4,requestId:request.requestId,ok:true,result:await this.phoneDispatch?.(peer.device_id as string,request.operation,request.body,deadline)};
       } catch(error) {return {protocol:4,requestId:request.requestId,ok:false,error:operationFailure(error)};}
     }
     const operation=z.object({ op:z.enum(["policy","deliver","receipts","cancel"]),snapshot:z.unknown().optional(),message:z.unknown().optional(),ids:z.array(z.object({id:z.uuid(),sourceId:z.uuid()}).strict()).max(100).optional(),id:z.uuid().optional(),sourceId:z.uuid().optional() }).strict().parse(input);
    if (operation.op==="policy") {
      return transaction(this.db,() => { this.apply(peer,operation.snapshot);return this.snapshot(peer); });
    }
     if (operation.op==="receipts") {
       return (operation.ids ?? []).map(ref => this.db.prepare("SELECT id,source_id,remote_stored_at,delivered_at,opened_at,outcome,expires_at,canceled_at FROM network_messages WHERE peer_id=? AND direction='in' AND id=? AND source_id=?").get(peer.id,ref.id,ref.sourceId)).filter(Boolean);
     }
     if(operation.op==="cancel") {
       if(!operation.id || !operation.sourceId) throw new GatewayError(400,"MESSAGE_REFERENCE_REQUIRED");
       const row=this.db.prepare("SELECT * FROM network_messages WHERE peer_id=? AND direction='in' AND source_id=? AND id=?").get(peer.id,operation.sourceId,operation.id);
       if(!row) throw new GatewayError(404,"MESSAGE_NOT_FOUND");
       transaction(this.db,()=>{
         this.db.prepare("UPDATE network_messages SET canceled_at=coalesce(canceled_at,?) WHERE seq=? AND delivered_at IS NULL").run(Date.now(),row.seq);
         audit(this.db,peer.id as string,"remote_message.canceled",{id:operation.id});
       });
       return this.db.prepare("SELECT id,delivered_at,opened_at,canceled_at,expires_at FROM network_messages WHERE seq=?").get(row.seq);
     }
    const message=remoteMessageSchema.parse(operation.message);
    const result=transaction(this.db,() => {
      if (deadline<=Date.now()) throw new DeliveryError("failed","Live handoff expired");
      this.apply(peer,operation.snapshot);
       const hash=sha256(canonical(message));
       const existing=this.db.prepare("SELECT * FROM network_messages WHERE peer_id=? AND direction='in' AND source_id=? AND id=?").get(peer.id,message.sourceId,message.id);
      if (existing) {
        if (existing.content_hash!==hash) throw new GatewayError(409,"Message ID conflicts with archive");
        if (existing.outcome==="rejected") throw new GatewayError(403,"Destination rejected this message");
         return { id:message.id,storedAt:existing.remote_stored_at,expiresAt:existing.expires_at,duplicate:true };
      }
      const destination=this.db.prepare("SELECT device_id FROM device_aliases WHERE membership_id=? AND public_id=?").get(membershipId,message.destinationId);
      const permitted=!!destination && this.routeAllowed(peer.id as string,destination.device_id as string,message.sourceId,"receive");
       const media=attachmentData(message.attachment);
       ensureCapacity(this.db,Buffer.byteLength(message.text)+(media?.length ?? 0),media?.length ?? 0);
       const storedAt=Date.now(),expiresAt=storedAt+deliveryPolicy(this.db).deliveryHours*3600000;
       this.db.prepare(`INSERT INTO network_messages(id,peer_id,direction,source_id,destination_id,text,content_hash,media_type,media,created_at,remote_stored_at,outcome,expires_at,media_hash)
          VALUES (?,?,'in',?,?,?,?,?,?,?,?,?,?,?)`).run(message.id,peer.id,message.sourceId,destination?.device_id ?? message.destinationId,message.text,hash,message.attachment?.mime ?? null,media,message.createdAt,storedAt,permitted ? "accepted" : "rejected",expiresAt,message.attachment?.sha256 ?? null);
      audit(this.db,peer.id as string,permitted ? "remote_message.archived" : "remote_message.incoming_rejected",{ messageId:message.id });
      if (deadline<=Date.now()) throw new DeliveryError("failed","Live handoff expired before archive commit");
      // Rejections must commit their review copy before returning failure.
       return { id:message.id,storedAt,expiresAt,rejected:!permitted };
    });
    return result;
  }
  async send(sourceId:string,peerId:string,input:unknown,deadline=Date.now()+10000,outboundHash?:string) {
    const peer=this.peer(peerId);
    if (!peer || peer.approved!==1 || peer.kind!=="household") throw new GatewayError(403,"Household is not approved");
    const message=remoteMessageSchema.parse(input),existing=this.db.prepare("SELECT * FROM network_messages WHERE peer_id=? AND direction='out' AND source_id=? AND id=?").get(peerId,sourceId,message.id);
    const hash=sha256(canonical([sourceId,message.destinationId,message.text,message.attachment ?? null]));
    const previouslyUnconfirmed=existing?.outcome==="unconfirmed" || existing?.outcome==="attempting";
    if (existing && existing.content_hash!==hash) throw new GatewayError(409,"MESSAGE_ID_CONFLICT");
    if (existing?.outcome==="accepted" || existing?.outcome==="rejected" || existing && (existing.canceled_at || Number(existing.expires_at)<=Date.now())) {
      return {id:message.id,duplicate:true,acceptance:existing.outcome==="accepted" ? "accepted" : existing.outcome==="failed" || existing.outcome==="rejected" ? "rejected" : "unconfirmed",acceptedAt:existing.remote_stored_at,expiresAt:existing.expires_at,
        delivery:existing.opened_at ? "opened" : existing.delivered_at ? "delivered" : existing.canceled_at ? "canceled" : Number(existing.expires_at)<=Date.now() ? "expired" : "pending"};
    }
    if(existing?.purged_at) throw new GatewayError(410,"CONTENT_PURGED_RETRY_NOT_ALLOWED");
    const attempt=`${peerId}/${sourceId}/${message.id}`;
    if (this.attempts.has(attempt)) throw new GatewayError(409,"This message is already being attempted");
    this.attempts.add(attempt);
    try {
      const alias=this.alias(peer.membership_id as string,sourceId),createdAt=Number(existing?.created_at ?? Date.now());
      const wire={ ...message,sourceId:alias.public_id as string,createdAt };
      const media=attachmentData(message.attachment);
      transaction(this.db,() => {
        if (!existing) {
          ensureCapacity(this.db,Buffer.byteLength(message.text)+(media?.length ?? 0),media?.length ?? 0);
          if(outboundHash) this.db.prepare("INSERT INTO outgoing_ids VALUES (?,?,?)").run(sourceId,message.id,outboundHash);
          this.db.prepare(`INSERT INTO network_messages(id,peer_id,direction,source_id,destination_id,text,content_hash,media_type,media,created_at,outcome,expires_at,media_hash)
            VALUES (?,?,'out',?,?,?,?,?,?,?,'attempting',?,?)`).run(message.id,peerId,sourceId,message.destinationId,message.text,hash,message.attachment?.mime ?? null,media,createdAt,createdAt+deliveryPolicy(this.db).deliveryHours*3600000,message.attachment?.sha256 ?? null);
        } else this.db.prepare("UPDATE network_messages SET outcome='attempting' WHERE seq=?").run(existing.seq);
        audit(this.db,sourceId,"remote_message.attempt",{messageId:message.id,peerId});
      });
      try {
        // Metadata exchange never transfers message contents.
        await this.exchange(peer,deadline);
        if(deadline<=Date.now()) throw new DeliveryError("failed");
        if(!this.routeAllowed(peerId,sourceId,message.destinationId,"send")) throw new GatewayError(403,"Both households must approve this route");
        if(media && media.length>Number(this.peer(peerId)!.attachment_bytes)) throw new GatewayError(413,"ATTACHMENT_TOO_LARGE");
        const result=z.object({ id:z.uuid(),storedAt:z.number(),expiresAt:z.number(),rejected:z.boolean().optional(),duplicate:z.boolean().optional() }).parse(await this.call(peer,{ op:"deliver",snapshot:this.snapshot(peer),message:wire },deadline));
        if(result.id!==message.id)throw new Error("Mismatched message acknowledgement");
        transaction(this.db,() => {
           this.db.prepare("UPDATE network_messages SET outcome=?,remote_stored_at=?,expires_at=? WHERE peer_id=? AND direction='out' AND source_id=? AND id=?").run(result.rejected ? "rejected" : "accepted",result.storedAt,result.expiresAt,peerId,sourceId,message.id);
          audit(this.db,sourceId,result.rejected ? "remote_message.rejected" : "remote_message.accepted",{ messageId:message.id,peerId });
        });
        if (result.rejected) throw new GatewayError(403,"Destination rejected this message");
        return { id:message.id,duplicate:!!existing,acceptance:"accepted",delivery:"pending",acceptedAt:result.storedAt,expiresAt:result.expiresAt };
      } catch(e) {
        const reported=previouslyUnconfirmed && (!(e instanceof DeliveryError) || e.outcome==="failed") ? new DeliveryError("unconfirmed") : e;
        const outcome=reported instanceof DeliveryError ? reported.outcome : reported instanceof GatewayError && reported.status>=400 && reported.status<500 ? "rejected" : "unconfirmed";
        transaction(this.db,() => {
           this.db.prepare("UPDATE network_messages SET outcome=? WHERE peer_id=? AND direction='out' AND source_id=? AND id=? AND outcome!='accepted'").run(outcome,peerId,sourceId,message.id);
          audit(this.db,sourceId,`remote_message.${outcome}`,{ messageId:message.id,peerId });
        });
        throw reported;
      }
    } finally { this.attempts.delete(attempt); }
  }
  directory(deviceId:string) {
    return this.db.prepare(`SELECT r.*,p.membership_id,m.label FROM group_remote_devices r JOIN group_peers p ON p.id=r.peer_id JOIN memberships m ON m.id=p.membership_id WHERE p.approved=1 AND m.enabled=1`).all()
      .filter(r => this.routeAllowed(r.peer_id as string,deviceId,r.id as string,"send"))
       .map(r => ({ id:r.id,name:r.name,peerId:r.peer_id,membershipId:r.membership_id,group:r.label,capabilities:JSON.parse(r.capabilities as string),canSend:true,attachmentBytes:Math.min(deliveryPolicy(this.db).attachmentBytes,Number(this.peer(r.peer_id as string)!.attachment_bytes)) }));
  }
  inbox(deviceId:string,history=false,after=0,limit=100,positionAfter=0) {
    return this.db.prepare(`SELECT ${messageColumns},position
      FROM network_messages WHERE direction='in' AND destination_id=? AND outcome='accepted' AND position>?
       AND seq>? ${history ? "" : "AND delivered_at IS NULL AND canceled_at IS NULL AND purged_at IS NULL AND expires_at>"+Date.now()}
      AND EXISTS (
        SELECT 1 FROM group_peers p JOIN memberships m ON m.id=p.membership_id
        JOIN device_aliases a ON a.membership_id=m.id AND a.device_id=network_messages.destination_id
        JOIN devices s ON s.id=a.device_id AND s.revoked_at IS NULL
        JOIN group_shares sh ON sh.peer_id=p.id AND sh.device_id=s.id
        JOIN group_routes lr ON lr.peer_id=p.id AND lr.local_id=s.id AND lr.remote_id=network_messages.source_id AND lr.receive_allowed=1
        JOIN group_peer_routes rr ON rr.peer_id=p.id AND rr.local_id=network_messages.source_id AND rr.remote_id=a.public_id AND rr.send_allowed=1
        JOIN group_remote_devices rs ON rs.peer_id=p.id AND rs.id=network_messages.source_id
        WHERE p.id=network_messages.peer_id AND p.approved=1 AND m.enabled=1
      ) ORDER BY position LIMIT ?`).all(deviceId,positionAfter,after,limit)
      .map(m => ({ ...m,id:m.id as string,peer_id:m.peer_id as string,delivered_at:m.delivered_at as number|null,remote:true }));
  }
  media(seq:number,res:Response) {
    const row=this.db.prepare("SELECT media_type,media FROM network_messages WHERE seq=?").get(seq);
    if (!row?.media) throw new GatewayError(404,"Attachment not found");
    res.setHeader("Content-Type",row.media_type as string);res.send(Buffer.from(row.media as Uint8Array));
  }
  async cancel(sourceId:string,peerId:string,id:string,admin=false) {
    const row=this.db.prepare("SELECT * FROM network_messages WHERE direction='out' AND source_id=? AND peer_id=? AND id=?").get(sourceId,peerId,id);
    if(!row) throw new GatewayError(404,"MESSAGE_NOT_FOUND");
    const peer=this.peer(peerId);
    if(!peer?.approved) throw new GatewayError(403,"PEER_REVOKED");
    try {
      const alias=this.alias(peer.membership_id as string,sourceId);
      const result=z.object({id:z.uuid(),delivered_at:z.number().nullable(),opened_at:z.number().nullable(),canceled_at:z.number().nullable(),expires_at:z.number()})
        .parse(await this.call(peer,{op:"cancel",id,sourceId:alias.public_id}));
      transaction(this.db,()=>{
        this.db.prepare("UPDATE network_messages SET delivered_at=coalesce(delivered_at,?),opened_at=coalesce(opened_at,?),canceled_at=coalesce(canceled_at,?) WHERE seq=?")
          .run(result.delivered_at,result.opened_at,result.canceled_at,row.seq);
        audit(this.db,admin ? "admin" : sourceId,"remote_message.cancellation_confirmed",{id,peerId});
      });return {...result,cancellation:"confirmed"};
    } catch { return {id,cancellation:"unconfirmed",label:"Cancellation unconfirmed",retry:"explicit"}; }
  }
  async receipts(deviceId:string,messageId?:string) {
    const rows=this.db.prepare(`SELECT * FROM network_messages WHERE direction='out' AND source_id=? ${messageId ? "AND id=?" : ""} ORDER BY seq DESC LIMIT 100`).all(...(messageId ? [deviceId,messageId] : [deviceId]));
    for (const peerId of new Set(rows.map(r => r.peer_id as string))) {
      const peer=this.peer(peerId);
      if (!peer?.approved) continue;
      try {
        const alias=this.alias(peer.membership_id as string,deviceId);
        const result=z.array(z.object({ id:z.uuid(),source_id:z.uuid(),remote_stored_at:z.number().nullable(),delivered_at:z.number().nullable(),opened_at:z.number().nullable(),outcome:z.string(),expires_at:z.number(),canceled_at:z.number().nullable() })).parse(await this.call(peer,{ op:"receipts",ids:rows.filter(r => r.peer_id===peerId).map(r => ({id:r.id,sourceId:alias.public_id})) }));
        transaction(this.db,() => {
          for (const r of result) {
            if(r.source_id!==alias.public_id || !rows.some(row=>row.peer_id===peerId && row.id===r.id)) throw new GatewayError(400,"UNEXPECTED_RECEIPT");
            this.db.prepare(`UPDATE network_messages SET remote_stored_at=coalesce(remote_stored_at,?),delivered_at=coalesce(delivered_at,?),
              opened_at=coalesce(opened_at,?),expires_at=?,canceled_at=coalesce(canceled_at,?),outcome=CASE WHEN outcome='unconfirmed' OR outcome='attempting' THEN 'accepted' ELSE outcome END
              WHERE peer_id=? AND direction='out' AND source_id=? AND id=? AND
              (remote_stored_at IS NULL OR (delivered_at IS NULL AND ? IS NOT NULL) OR (opened_at IS NULL AND ? IS NOT NULL) OR (canceled_at IS NULL AND ? IS NOT NULL) OR expires_at!=?)`)
              .run(r.remote_stored_at,r.delivered_at,r.opened_at,r.expires_at,r.canceled_at,peerId,deviceId,r.id,r.delivered_at,r.opened_at,r.canceled_at,r.expires_at);
          }
        });
      } catch { /* User requested refresh; keep last confirmed state if remote is offline. */ }
    }
    return this.db.prepare("SELECT id,peer_id,destination_id,created_at,remote_stored_at,delivered_at,opened_at,outcome FROM network_messages WHERE direction='out' AND source_id=? ORDER BY seq DESC LIMIT 100").all(deviceId);
  }
  private async accept(membershipId:string,card:Card) {
    const m=this.member(membershipId);if (card.id===m.public_id) throw new GatewayError(400,"Cannot connect to yourself");
    const previous=this.db.prepare("SELECT * FROM group_peers WHERE membership_id=? AND public_id=?").get(m.id,card.id);
    if (previous && previous.card!==JSON.stringify(card)) throw new GatewayError(409,"Peer keys changed; independent re-enrollment required");
    const test=await fingerprint(card);if (!test) throw new Error("Invalid card");
    this.db.prepare("INSERT INTO group_peers(id,membership_id,public_id,card) VALUES (?,?,?,?) ON CONFLICT(membership_id,public_id) DO UPDATE SET approved=1")
      .run(randomUUID(),m.id,card.id,JSON.stringify(card));
    this.policy(m.id);
  }
  adminRouter() {
    const r=Router();
    r.get("/",async (_req,res) => res.json(await this.status()));
    r.post("/memberships",async (req,res) => {
      const input=z.object({ origin:z.url(),label:z.string().min(1).max(80),alias:z.string().regex(/^[a-z0-9][a-z0-9-]{2,39}$/),name:z.string().min(1).max(80),enrollmentCode:z.string().min(16).max(500) }).strict().parse(req.body);
      const origin=this.validateUrl(input.origin);
      let m=this.memberships().find(m => m.origin===origin);
      if (!m) {
        const identity=await createIdentity(input.name),id=randomUUID();
        transaction(this.db,() => {
          this.db.prepare("INSERT INTO memberships VALUES (?,?,?,?,?,?,0,?)").run(id,origin,input.label,identity.card.id,input.alias,JSON.stringify(identity),Date.now());
          audit(this.db,"admin","membership.created",{ membershipId:id,origin });
        });
        m=this.member(id);
      }
      if (m.alias!==input.alias) throw new GatewayError(409,"An existing membership must retain its enrollment alias");
      await this.connection(m).enroll(m.alias,input.enrollmentCode);
      this.db.prepare("UPDATE memberships SET enabled=1 WHERE id=?").run(m.id);
      await this.connection(m).connect();res.status(201).json({ id:m.id,publicId:m.public_id });
    });
    r.post("/memberships/:id/connect",async (req,res) => { const m=this.member(z.uuid().parse(req.params.id));this.db.prepare("UPDATE memberships SET enabled=1 WHERE id=?").run(m.id);await this.connection(m).connect();res.json({ ok:true }); });
    r.post("/memberships/:id/disable",(req,res) => {
      const m=this.member(z.uuid().parse(req.params.id));this.connection(m).close();this.db.prepare("UPDATE memberships SET enabled=0 WHERE id=?").run(m.id);
      audit(this.db,"admin","membership.disabled",{ membershipId:m.id });res.json({ ok:true });
    });
    r.post("/invitations",(req,res) => {
      const { membershipId }=z.object({ membershipId:z.uuid() }).parse(req.body),m=this.member(membershipId);
      const token=secret(),id=randomUUID(),expiresAt=Date.now()+86400000;
      this.db.prepare("INSERT INTO group_invites VALUES (?,?,?,?,NULL)").run(id,m.id,digest(token),expiresAt);
      audit(this.db,"admin","household.invitation_created",{ membershipId,id });
      res.status(201).json({ code:encode({ v:4,kind:"invitation",id,secret:token,expiresAt,origin:m.origin,card:(JSON.parse(m.identity) as Identity).card }) });
    });
    r.post("/accept",async (req,res) => {
      const { membershipId,code }=z.object({ membershipId:z.uuid(),code:z.string().max(18000) }).strict().parse(req.body);
      const m=this.member(membershipId),input=z.object({
        v:z.literal(4),kind:z.enum(["invitation","response"]),id:z.uuid(),secret:z.string().min(40).max(100),
        expiresAt:z.number(),origin:z.string(),card:cardSchema,to:z.uuid().optional(),
      }).strict().parse(decode(code));
      if (input.origin!==m.origin || input.expiresAt<Date.now()) throw new GatewayError(400,"Invitation is expired or belongs to another friend group");
      if (input.kind==="response") {
        const invite=this.db.prepare("SELECT * FROM group_invites WHERE id=? AND membership_id=? AND used_at IS NULL AND expires_at>?").get(input.id,m.id,Date.now());
        if (!invite || invite.secret_hash!==digest(input.secret) || input.to!==m.public_id) throw new GatewayError(400,"Invitation response rejected");
        await this.accept(m.id,input.card);this.db.prepare("UPDATE group_invites SET used_at=? WHERE id=?").run(Date.now(),input.id);
        res.json({ ok:true });return;
      }
      await this.accept(m.id,input.card);
      res.json({ response:encode({ ...input,kind:"response",to:input.card.id,card:(JSON.parse(m.identity) as Identity).card }) });
    });
    r.put("/sharing",(req,res) => {
      const b=z.object({ peerId:z.uuid(),deviceIds:z.array(z.uuid()).max(100) }).parse(req.body),p=this.peer(b.peerId);
      if (!p?.approved) throw new GatewayError(403,"Household is not approved");
      transaction(this.db,() => {
        this.db.prepare("DELETE FROM group_shares WHERE peer_id=?").run(p.id);
        for (const id of new Set(b.deviceIds)) { this.alias(p.membership_id as string,id);this.db.prepare("INSERT INTO group_shares VALUES (?,?)").run(p.id,id); }
        this.policy(p.membership_id as string);audit(this.db,"admin","household.sharing_changed",b);
      });res.json({ ok:true });
    });
    r.put("/aliases",(req,res) => {
      const b=z.object({ membershipId:z.uuid(),deviceId:z.uuid(),name:z.string().min(1).max(80) }).parse(req.body);
      this.member(b.membershipId);this.alias(b.membershipId,b.deviceId);
      transaction(this.db,() => { this.db.prepare("UPDATE device_aliases SET name=? WHERE membership_id=? AND device_id=?").run(b.name,b.membershipId,b.deviceId);this.policy(b.membershipId);audit(this.db,"admin","device.alias_changed",b); });res.json({ ok:true });
    });
    r.put("/routes",(req,res) => {
      const b=z.object({ peerId:z.uuid(),localId:z.uuid(),remoteId:z.uuid(),send:z.boolean(),receive:z.boolean() }).parse(req.body);
      if (!this.peer(b.peerId)?.approved || !this.db.prepare("SELECT 1 FROM group_shares WHERE peer_id=? AND device_id=?").get(b.peerId,b.localId) || !this.db.prepare("SELECT 1 FROM group_remote_devices WHERE peer_id=? AND id=?").get(b.peerId,b.remoteId)) throw new GatewayError(400,"Both devices must be shared first");
      transaction(this.db,() => {
        this.db.prepare("INSERT INTO group_routes VALUES (?,?,?,?,?) ON CONFLICT(peer_id,local_id,remote_id) DO UPDATE SET send_allowed=excluded.send_allowed,receive_allowed=excluded.receive_allowed").run(b.peerId,b.localId,b.remoteId,Number(b.send),Number(b.receive));
        this.policy(this.peer(b.peerId)!.membership_id as string);audit(this.db,"admin","remote_route.changed",b);
      });res.json({ ok:true });
    });
    r.post("/peers/:id/revoke",(req,res) => {
      const id=z.uuid().parse(req.params.id),p=this.peer(id);if (!p) throw new GatewayError(404,"Peer not found");
      if(p.kind==="phone") throw new GatewayError(400,"Revoke phone gateways under Devices");
      transaction(this.db,() => { this.db.prepare("UPDATE group_peers SET approved=0 WHERE id=?").run(id);this.db.prepare("DELETE FROM group_routes WHERE peer_id=?").run(id);this.db.prepare("DELETE FROM group_shares WHERE peer_id=?").run(id);this.policy(p.membership_id as string);audit(this.db,"admin","household.revoked",{ peerId:id }); });
      this.endpoints.get(p.membership_id as string)?.unavailable(p.public_id as string);res.json({ ok:true });
    });
    r.post("/sync",async (req,res) => { const { membershipId }=z.object({ membershipId:z.uuid().optional() }).parse(req.body);await this.sync(membershipId);res.json({ ok:true }); });
    r.get("/messages",(req,res) => {
      const after=z.coerce.number().int().min(0).default(0).parse(req.query.after);
      res.json(this.db.prepare(`SELECT ${messageColumns} FROM network_messages WHERE seq>? ORDER BY seq LIMIT 100`).all(after));
    });
    r.get("/archive/:seq/media",(req,res) => this.media(z.coerce.number().int().positive().parse(req.params.seq),res));
    return r;
  }
  async status() {
    return {
      protocol:4,transport:"live-only",
      memberships:await Promise.all(this.memberships().map(async m => ({
        id:m.id,origin:m.origin,label:m.label,alias:m.alias,publicId:m.public_id,enabled:!!m.enabled,online:this.connections.get(m.id)?.online ?? false,
        fingerprint:await fingerprint((JSON.parse(m.identity) as Identity).card),
        peers:await Promise.all(this.db.prepare("SELECT * FROM group_peers WHERE membership_id=? AND kind='household'").all(m.id).map(async p => ({
          id:p.id,publicId:p.public_id,name:cardSchema.parse(JSON.parse(p.card as string)).name,approved:!!p.approved,
          fingerprint:await fingerprint(cardSchema.parse(JSON.parse(p.card as string))),
          devices:this.db.prepare("SELECT * FROM group_remote_devices WHERE peer_id=?").all(p.id),
          sharedDeviceIds:this.db.prepare("SELECT device_id FROM group_shares WHERE peer_id=?").all(p.id).map(s => s.device_id),
          routes:this.db.prepare("SELECT * FROM group_routes WHERE peer_id=?").all(p.id),
          remoteRoutes:this.db.prepare("SELECT * FROM group_peer_routes WHERE peer_id=?").all(p.id),
        }))),
      }))),
    };
  }
  async start() {
    // Interrupted attempts are never retried automatically.
    this.db.prepare("UPDATE network_messages SET outcome='unconfirmed' WHERE direction='out' AND outcome='attempting'").run();
    for (const m of this.memberships().filter(m => m.enabled)) void this.connection(m).connect().catch(() => {});
  }
  async stop() { for (const c of this.connections.values()) c.close(); }
}
