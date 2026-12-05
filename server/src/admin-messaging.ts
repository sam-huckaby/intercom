import {randomUUID} from "node:crypto";
import {Router} from "express";
import {z} from "zod";
import {audit,setting,setSetting,transaction,type DB} from "./database.js";
import {GatewayError} from "./errors.js";
import type {DeviceService} from "./devices.js";

/** A durable local conversation identity, authorized only by an admin cookie.
 * No signing private key exists and it cannot authenticate through device RPC. */
export function adminMessagingRouter(db:DB,devices:DeviceService) {
  const router=Router();
  function identity() {
    const id=setting(db,"admin_messaging_device_id");
    return id ? db.prepare("SELECT id,name FROM devices WHERE id=? AND scope='admin'").get(id) : undefined;
  }
  function ensureIdentity() {
    const existing=identity();
    if(existing)return existing;
    return transaction(db,()=>{
      const id=randomUUID(),name="Admin";
      db.prepare("INSERT INTO devices(id,name,public_key,capabilities,scope,created_at) VALUES (?,?,?,?,'admin',?)")
        .run(id,name,`admin:${randomUUID()}`,JSON.stringify({composeText:true,displayText:true,
          captureAudio:false,captureImage:false,captureVideo:false,displayImages:false,playAudio:false,playVideo:false}),Date.now());
      setSetting(db,"admin_messaging_device_id",id);
      audit(db,"admin","admin.messaging_created",{deviceId:id});
      return {id,name};
    });
  }
  router.get("/profile",(_req,res)=>res.json(identity() ?? {id:null,name:"Admin"}));
  router.put("/profile",(req,res)=>{
    const {name}=z.object({name:z.string().trim().min(1).max(80)}).strict().parse(req.body);
    const profile=ensureIdentity();
    transaction(db,()=>{
      db.prepare("UPDATE devices SET name=? WHERE id=?").run(name,profile.id);
      audit(db,"admin","admin.display_name_changed",{deviceId:profile.id,name});
    });
    res.json({id:profile.id,name});
  });
  router.post("/send",async(req,res)=>{
    const body=z.object({id:z.uuid(),destinationId:z.uuid(),text:z.string().max(16000).refine(s=>s.trim().length>0)}).strict().parse(req.body);
    if(!db.prepare("SELECT 1 FROM devices WHERE id=? AND revoked_at IS NULL AND scope!='admin'").get(body.destinationId))
      throw new GatewayError(404,"Active recipient not found");
    const profile=ensureIdentity();
    res.json(await devices.send(profile.id as string,{id:body.id,destination:{deviceId:body.destinationId},text:body.text}));
  });
  router.get("/messages",(req,res)=>{
    const {after,limit}=z.object({after:z.coerce.number().int().min(0).default(0),limit:z.coerce.number().int().min(1).max(100).default(100)}).parse(req.query);
    const profile=identity();
    if(!profile){res.json([]);return;}
    // Do not acknowledge on archive/inbox listing. Only explicit conversation
    // review below supplies delivered/opened evidence.
    res.json(db.prepare(`SELECT seq,id,source_id,destination_id,text,created_at,delivered_at,opened_at,expires_at,canceled_at,purged_at,outcome
      FROM messages WHERE (source_id=? OR destination_id=?) AND seq>? ORDER BY seq LIMIT ?`).all(profile.id,profile.id,after,limit));
  });
  router.post("/acknowledge",async(req,res)=>{
    const {id,sourceId}=z.object({id:z.uuid(),sourceId:z.uuid()}).strict().parse(req.body);
    const profile=identity();
    if(!profile)throw new GatewayError(404,"Admin identity not configured");
    const row=db.prepare("SELECT * FROM messages WHERE id=? AND source_id=? AND destination_id=?").get(id,sourceId,profile.id);
    if(!row || row.outcome!=="accepted" || row.purged_at || row.canceled_at || !row.delivered_at && Number(row.expires_at)<=Date.now())
      throw new GatewayError(410,"Message unavailable");
    await devices.rpc(profile.id as string,"message.acknowledge",{id,sourceId,status:"delivered"});
    await devices.rpc(profile.id as string,"message.acknowledge",{id,sourceId,status:"opened"});
    res.json({ok:true});
  });
  return router;
}
