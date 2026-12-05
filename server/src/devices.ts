import { z } from "zod";
import { audit,setting,transaction,waitForChanges,type DB } from "./database.js";
import { GatewayError,DeliveryError } from "./errors.js";
import type { Federation } from "./federation.js";
import { capsSchema,remoteMessageSchema,sha256 } from "./protocol.js";
import { deliveryPolicy,ensureCapacity,eligible,deliveryState,CHUNK_BYTES } from "./delivery.js";
import { canonical } from "./wire.js";
import { gatewayKey,signPacket,verifyPacket } from "./signing.js";

const uuid=z.uuid();
const reference=z.object({id:uuid,sourceId:uuid,peerId:uuid.optional()}).strict();
const attachment=remoteMessageSchema.shape.attachment;
export const messageInput=z.object({
  id:uuid,destination:z.object({deviceId:uuid,peerId:uuid.optional()}).strict(),
  text:z.string().max(16000).default(""),attachment,
}).strict().refine(b=>b.text.trim().length>0 || !!b.attachment,"Empty message");
type Row=Record<string,import("node:sqlite").SQLOutputValue>;
export function attachmentData(input:z.infer<typeof attachment>) {
  if (!input) return null;
  const data=Buffer.from(input.base64,"base64url");
  if (data.toString("base64url")!==input.base64 || data.length!==input.size || sha256(data)!==input.sha256) throw new GatewayError(400,"ATTACHMENT_DIGEST_OR_SIZE_MISMATCH");
  return data;
}
const columns="seq,id,source_id,destination_id,text,content_hash,media_type,media_hash,length(media) AS media_bytes,created_at,delivered_at,opened_at,expires_at,canceled_at,purged_at";
export class DeviceService {
  constructor(private db:DB,private federation:Federation) {}
  private active(id:string) {
    const d=this.db.prepare("SELECT * FROM devices WHERE id=? AND revoked_at IS NULL").get(id);
    if (!d) throw new GatewayError(401,"DEVICE_REVOKED_OR_UNKNOWN");return d;
  }
  private allowed(from:string,to:string) {
    if(this.adminPair(from,to))return true;
    if(!this.visible(from,to))return false;
    const phone=this.db.prepare("SELECT 1 FROM devices WHERE id IN(?,?) AND scope='phone'").get(from,to);
    return (this.db.prepare("SELECT allowed FROM permissions WHERE source_id=? AND destination_id=?").get(from,to)?.allowed ?? (phone ? 0 : 1))===1;
  }
  private visible(from:string,to:string) {
    if(this.adminPair(from,to))return true;
    if(from===to)return true;
    const row=this.db.prepare("SELECT visible FROM visibility WHERE source_id=? AND destination_id=?").get(from,to);
    if(row)return row.visible===1;
    return !this.db.prepare("SELECT 1 FROM devices WHERE id IN(?,?) AND scope='phone'").get(from,to);
  }
  private adminPair(from:string,to:string) {
    return !!this.db.prepare("SELECT 1 FROM devices WHERE id IN(?,?) AND scope='admin'").get(from,to);
  }
  directory(deviceId:string) {
    const d=this.active(deviceId);
    return {
      deviceId,gatewayId:setting(this.db,"network_id"),household:setting(this.db,"household"),attachmentBytes:deliveryPolicy(this.db).attachmentBytes,
      devices:this.db.prepare(`SELECT id,name,capabilities,last_seen_at FROM devices WHERE revoked_at IS NULL ${d.scope==="lan-test" ? "AND scope!='phone'" : ""} ORDER BY name`).all()
        .filter(s=>this.visible(deviceId,s.id as string))
        .map(s=>({...s,capabilities:JSON.parse(s.capabilities as string),canSend:this.allowed(deviceId,s.id as string)})),
      remoteDevices:d.scope==="device" ? this.federation.directory(deviceId) : [],
    };
  }
  async send(deviceId:string,input:unknown,deadline?:number) {
    const d=this.active(deviceId),body=messageInput.parse(input),media=attachmentData(body.attachment);
    if(deadline!==undefined && deadline<=Date.now())throw new DeliveryError("failed","Request expired before archival");
    const hash=sha256(canonical(body));
    const reserved=this.db.prepare("SELECT content_hash FROM outgoing_ids WHERE source_id=? AND id=?").get(deviceId,body.id);
    if(reserved && reserved.content_hash!==hash) throw new GatewayError(409,"MESSAGE_ID_CONFLICT");
    if (body.destination.peerId) {
      if (d.scope!=="device") throw new GatewayError(403,"LOCAL_ONLY_DEVICE");
      return this.federation.send(deviceId,body.destination.peerId,{
        kind:"message",id:body.id,sourceId:deviceId,destinationId:body.destination.deviceId,text:body.text,createdAt:Date.now(),
        ...(body.attachment ? {attachment:body.attachment} : {}),
      },Math.min(deadline ?? Infinity,Date.now()+10000),hash);
    }
    const existing=this.db.prepare("SELECT * FROM messages WHERE source_id=? AND id=?").get(deviceId,body.id);
    if (existing) {
      if (existing.content_hash!==hash) throw new GatewayError(409,"MESSAGE_ID_CONFLICT");
      return this.statusRow(existing,true);
    }
    const destination=this.db.prepare("SELECT * FROM devices WHERE id=? AND revoked_at IS NULL").get(body.destination.deviceId);
    const permitted=!!destination && this.allowed(deviceId,body.destination.deviceId);
    // A LAN-only test credential may never be used to enqueue to a roaming phone.
    if (d.scope==="lan-test" && destination?.scope==="phone" || d.scope==="phone" && destination?.scope==="lan-test") throw new GatewayError(403,"LOCAL_ONLY_DEVICE");
    const result=transaction(this.db,()=>{
      ensureCapacity(this.db,Buffer.byteLength(body.text)+(media?.length ?? 0),media?.length ?? 0);
      const now=Date.now(),expires=now+deliveryPolicy(this.db).deliveryHours*3600000;
      this.db.prepare("INSERT INTO outgoing_ids VALUES (?,?,?)").run(deviceId,body.id,hash);
      this.db.prepare(`INSERT INTO messages(id,source_id,destination_id,text,content_hash,media_type,media,media_hash,created_at,expires_at,outcome) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
        .run(body.id,deviceId,body.destination.deviceId,body.text,hash,body.attachment?.mime ?? null,media,body.attachment?.sha256 ?? null,now,expires,permitted ? "accepted" : "rejected");
      audit(this.db,deviceId,permitted ? "message.accepted" : "message.rejected",{messageId:body.id,destinationId:body.destination.deviceId});
      if(deadline!==undefined && deadline<=Date.now())throw new DeliveryError("failed","Request expired before archive commit");
      return this.db.prepare("SELECT * FROM messages WHERE source_id=? AND id=?").get(deviceId,body.id)!;
    });
    if(!permitted) throw new GatewayError(403,"DESTINATION_UNAVAILABLE_OR_BLOCKED");
    return this.statusRow(result);
  }
  private statusRow(row:Row,duplicate=false) {
    const state=deliveryState(row);
    const acceptance=row.outcome==="rejected" ? "rejected" : row.direction==="out" ? row.outcome==="accepted" ? "accepted" : row.outcome==="failed" ? "rejected" : "unconfirmed" : "accepted";
    return {id:row.id,sourceId:row.source_id,acceptance,
      delivery:state,acceptedAt:acceptance==="accepted" ? row.remote_stored_at ?? row.created_at : null,archivedAt:row.created_at,expiresAt:row.expires_at,
      deadlineAuthority:row.direction==="out" && acceptance!=="accepted" ? "source-attempts" : "recipient",
      deliveredAt:row.delivered_at,openedAt:row.opened_at,canceledAt:row.canceled_at,duplicate,
      label:state==="delivered" ? "Delivered" : state==="opened" ? "Opened" : state==="canceled" ? "Canceled" : acceptance==="rejected" ? "Failed" : acceptance==="unconfirmed" ? "Delivery unconfirmed"
        : state==="expired" || Date.now()-Number(row.created_at)>=60000 ? "Delivery unconfirmed" : "Delivering…",
      attemptsStopped:state==="expired" || state==="canceled" || acceptance!=="accepted"};
  }
  private find(deviceId:string,ref:z.infer<typeof reference>,admin=false):{row:Row;table:"messages"|"network_messages"} {
    const device=this.active(deviceId);
    if(device.scope==="lan-test" && ref.peerId) throw new GatewayError(403,"LOCAL_ONLY_DEVICE");
    const table=ref.peerId ? "network_messages" : "messages";
    const row=ref.peerId ? this.db.prepare(`SELECT ${columns},peer_id,direction,outcome,remote_stored_at FROM network_messages WHERE peer_id=? AND source_id=? AND id=?`).get(ref.peerId,ref.sourceId,ref.id)
      : this.db.prepare(`SELECT ${columns},outcome FROM messages WHERE source_id=? AND id=?`).get(ref.sourceId,ref.id);
    const authorized=row && (table==="messages" ? row.source_id===deviceId || row.destination_id===deviceId
      : row.direction==="in" ? row.destination_id===deviceId : row.source_id===deviceId);
    if (!row || (!admin && !authorized)) throw new GatewayError(404,"MESSAGE_NOT_FOUND");
    if(!admin && row.outcome==="rejected" && !(table==="messages" ? row.source_id===deviceId : row.direction==="out")) throw new GatewayError(403,"DESTINATION_BLOCKED");
    if (ref.peerId && row.direction==="in" && !this.federation.routeAllowed(ref.peerId,deviceId,row.source_id as string,"receive")) throw new GatewayError(403,"DESTINATION_BLOCKED");
    return {row,table};
  }
  private view(row:Row) {
    return {...this.statusRow(row),destinationId:row.destination_id,...(row.peer_id ? {peerId:row.peer_id} : {}),
      text:row.text,attachment:row.media_type ? {mime:row.media_type,size:row.media_bytes,sha256:row.media_hash} : null};
  }
  private cursor(deviceId:string,kind:string,after:number) {
    const body={deviceId,kind,after,expiresAt:Date.now()+7*86400000,gatewayId:setting(this.db,"network_id")};
    return Buffer.from(canonical(body)).toString("base64url")+"."+signPacket(gatewayKey(this.db),"intercom-v4/cursor",body);
  }
  private after(deviceId:string,kind:string,cursor?:string) {
    if (!cursor) return 0;
    try {
      const [raw,sig,...extra]=cursor.split("."),b=JSON.parse(Buffer.from(raw,"base64url").toString());
      if (extra.length || b.deviceId!==deviceId || b.kind!==kind || b.gatewayId!==setting(this.db,"network_id") || b.expiresAt<=Date.now() ||
        !Number.isSafeInteger(b.after) || b.after<0 || !verifyPacket(gatewayKey(this.db).publicKey,"intercom-v4/cursor",b,sig)) throw new Error();
      return b.after as number;
    } catch { throw new GatewayError(409,"RESYNC_REQUIRED"); }
  }
  private getWhere(table:"messages"|"network_messages",row:Row) {
    return table==="messages" ? {sql:"source_id=? AND id=?",args:[row.source_id,row.id]} :
      {sql:"peer_id=? AND direction=? AND source_id=? AND id=?",args:[row.peer_id,row.direction,row.source_id,row.id]};
  }
  async cancel(deviceId:string,ref:z.infer<typeof reference>,admin=false) {
    const {row,table}=this.find(deviceId,ref,admin);
    if (!admin && (row.source_id!==deviceId || table==="network_messages" && row.direction!=="out")) throw new GatewayError(403,"ONLY_SENDER_CAN_CANCEL");
    if(row.outcome==="rejected")return this.statusRow(row);
    if (table==="network_messages" && row.direction==="out") return this.federation.cancel(deviceId,ref.peerId!,ref.id,admin);
    const where=this.getWhere(table,row);
    transaction(this.db,()=>{
      this.db.prepare(`UPDATE ${table} SET canceled_at=coalesce(canceled_at,?) WHERE ${where.sql} AND delivered_at IS NULL`).run(Date.now(),...where.args);
      audit(this.db,admin ? "admin" : deviceId,"message.canceled",{id:row.id});
    });
    return this.statusRow({...row,canceled_at:row.delivered_at ? row.canceled_at : row.canceled_at ?? Date.now()});
  }
  async rpc(deviceId:string,operation:string,input:unknown,context:{deadline?:number;signal?:AbortSignal}={}):Promise<unknown> {
    const d=this.active(deviceId);
    if(context.deadline!==undefined && context.deadline<=Date.now())throw new DeliveryError("failed","Request expired");
    if (operation==="directory.list") { z.object({}).strict().parse(input);return this.directory(deviceId); }
    if (operation==="message.send") return this.send(deviceId,input,context.deadline);
    if (operation==="device.preferences") {
      const b=z.object({openedReceipts:z.boolean()}).strict().parse(input);
      this.db.prepare("UPDATE devices SET opened_receipts=? WHERE id=?").run(Number(b.openedReceipts),deviceId);return {ok:true};
    }
    if (operation==="device.disconnect") {
      z.object({}).strict().parse(input);this.revoke(deviceId);return {ok:true,relayCleanup:await this.federation.revokePhone(deviceId)};
    }
    if (operation==="inbox.list" || operation==="changes.list") {
      const b=z.object({cursor:z.string().max(2048).optional(),limit:z.number().int().min(1).max(100).default(50),
        ...(operation==="changes.list" ? {reset:z.boolean().optional(),waitMs:z.number().int().min(0).max(25000).optional()} : {})}).strict().parse(input);
      const after=this.after(deviceId,operation,b.cursor);
      if (operation==="inbox.list") {
        // Stable global change sequence also supplies an opaque paging position.
        const rows=this.db.prepare(`SELECT m.*,length(m.media) AS media_bytes,NULL AS peer_id,'local' AS direction
          FROM messages m WHERE destination_id=? AND outcome='accepted' AND delivered_at IS NULL AND canceled_at IS NULL AND purged_at IS NULL AND expires_at>? AND position>?
          AND (EXISTS(SELECT 1 FROM devices a WHERE a.id IN(m.source_id,m.destination_id) AND a.scope='admin') OR (
          NOT EXISTS(SELECT 1 FROM permissions p WHERE p.source_id=m.source_id AND p.destination_id=m.destination_id AND allowed=0)
          AND NOT EXISTS(SELECT 1 FROM visibility v WHERE v.source_id=m.source_id AND v.destination_id=m.destination_id AND visible=0)))
          AND EXISTS(SELECT 1 FROM devices s WHERE s.id=m.source_id AND revoked_at IS NULL ${d.scope==="lan-test" ? "AND scope!='phone'" : ""})
          ORDER BY position LIMIT ?`).all(deviceId,Date.now(),after,b.limit+1);
        const remote=d.scope==="lan-test" ? [] : this.federation.inbox(deviceId,false,0,b.limit+1,after);
        const all=[...rows,...remote].map(row=>({row,position:Number((row as Row).position)})).sort((a,b)=>a.position-b.position);
        const page=all.slice(0,b.limit);
        return {items:page.map(x=>this.view(x.row as Row)),cursor:page.length ? this.cursor(deviceId,operation,page.at(-1)!.position) : null,hasMore:all.length>b.limit};
      }
      if(b.reset) {
        if(b.cursor) throw new GatewayError(400,"RESET_WITH_CURSOR");
        return {items:[],cursor:this.cursor(deviceId,operation,Number(this.db.prepare("SELECT coalesce(max(seq),0) AS n FROM changes").get()!.n)),hasMore:false};
      }
      const floor=Number(this.db.prepare("SELECT coalesce(min(seq),1) AS n FROM changes").get()!.n);
      if(after<floor-1) throw new GatewayError(409,"RESYNC_REQUIRED");
      if(b.waitMs) {
        await waitForChanges(this.db,after,Math.max(0,Math.min(Number(b.waitMs),(context.deadline ?? Date.now()+26000)-Date.now()-500)),context.signal);
        this.active(deviceId);
      }
      const changes=this.db.prepare("SELECT * FROM changes WHERE seq>? ORDER BY seq LIMIT ?").all(after,b.limit);
      const items:unknown[]=[];
      for (const change of changes) {
        const row=this.db.prepare(`SELECT * FROM ${change.archive==="local" ? "messages" : "network_messages"} WHERE seq=?`).get(change.message_seq);
        const authorized=row && (change.archive==="local" ? row.source_id===deviceId || row.destination_id===deviceId && row.outcome==="accepted"
          : row.direction==="in" ? row.destination_id===deviceId && row.outcome==="accepted" : row.source_id===deviceId);
        if (row && authorized && !(d.scope==="lan-test" && change.archive!=="local")) items.push({...this.statusRow(row),...(row.peer_id ? {peerId:row.peer_id} : {})});
      }
      return {items,cursor:this.cursor(deviceId,operation,Number(changes.at(-1)?.seq ?? after)),hasMore:changes.length===b.limit};
    }
    if (operation==="message.cancel") return this.cancel(deviceId,reference.parse(input));
    if(!["message.get","attachment.get","message.acknowledge","message.status"].includes(operation)) throw new GatewayError(400,"UNKNOWN_OPERATION");
    const schema=operation==="attachment.get" ? reference.extend({offset:z.number().int().min(0).default(0)}).strict()
      : operation==="message.acknowledge" ? reference.extend({status:z.enum(["delivered","opened"])}).strict() : reference;
    const b:z.infer<typeof reference>&{offset?:number;status?:"delivered"|"opened"}=schema.parse(input);
    const {row,table}=this.find(deviceId,b);
    if (d.scope==="lan-test" && table==="network_messages") throw new GatewayError(403,"LOCAL_ONLY_DEVICE");
    if (operation==="message.acknowledge") {
      if (!b.status || row.destination_id!==deviceId || table==="network_messages" && row.direction!=="in") throw new GatewayError(403,"ACKNOWLEDGMENT_REJECTED");
      if (b.status==="opened" && !d.opened_receipts) return {ok:true,omitted:true};
      if (b.status==="opened" && !row.delivered_at) throw new GatewayError(409,"ACKNOWLEDGE_STORAGE_FIRST");
      const where=this.getWhere(table,row);
      transaction(this.db,()=>{
        this.db.prepare(`UPDATE ${table} SET ${b.status}_at=coalesce(${b.status}_at,?) WHERE ${where.sql}`).run(Date.now(),...where.args);
        audit(this.db,deviceId,`message.${b.status}`,{id:b.id,sourceId:b.sourceId});
      });return {ok:true};
    }
    if (operation==="message.status") {
      if (table==="network_messages" && row.direction==="out") {
        await this.federation.receipts(deviceId,b.id);
        return this.statusRow(this.find(deviceId,b).row);
      }
      return this.statusRow(row);
    }
    if (operation==="message.get" || operation==="attachment.get") {
      if (row.destination_id===deviceId && !row.delivered_at && !eligible(row)) throw new GatewayError(410,"DELIVERY_STOPPED");
      if (table==="messages" && row.destination_id===deviceId && !this.allowed(row.source_id as string,deviceId)) throw new GatewayError(403,"DESTINATION_BLOCKED");
      if (operation==="message.get") return this.view(row);
      if (!row.media_type || row.purged_at) throw new GatewayError(404,"ATTACHMENT_NOT_FOUND");
      const offset=b.offset ?? 0;
      const where=this.getWhere(table,row);
      const part=this.db.prepare(`SELECT substr(media,?,?) AS data,length(media) AS total FROM ${table} WHERE ${where.sql}`).get(offset+1,CHUNK_BYTES,...where.args)!;
      if (offset>Number(part.total)) throw new GatewayError(400,"INVALID_OFFSET");
      return {offset,total:part.total,sha256:row.media_hash,data:Buffer.from(part.data as Uint8Array).toString("base64url")};
    }
    throw new GatewayError(400,"UNKNOWN_OPERATION");
  }
  revoke(deviceId:string) {
    if(this.db.prepare("SELECT 1 FROM devices WHERE id=? AND scope='admin'").get(deviceId))throw new GatewayError(400,"Gateway messaging identity cannot be revoked");
    transaction(this.db,()=>{
      this.db.prepare("UPDATE devices SET revoked_at=coalesce(revoked_at,?) WHERE id=?").run(Date.now(),deviceId);
      this.db.prepare("UPDATE messages SET canceled_at=coalesce(canceled_at,?) WHERE (destination_id=? OR source_id=?) AND delivered_at IS NULL").run(Date.now(),deviceId,deviceId);
      this.db.prepare("UPDATE network_messages SET canceled_at=coalesce(canceled_at,?) WHERE (destination_id=? OR source_id=?) AND delivered_at IS NULL").run(Date.now(),deviceId,deviceId);
      this.db.prepare("UPDATE group_peers SET approved=0 WHERE device_id=?").run(deviceId);
      this.federation.policy();audit(this.db,"admin","device.revoked",{deviceId});
    });
  }
}
