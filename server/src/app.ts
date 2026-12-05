import express,{type Request,type Response,type NextFunction} from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import {existsSync} from "node:fs";
import {resolve} from "node:path";
import {z} from "zod";
import {audit,setting,setSetting,transaction,type DB} from "./database.js";
import {digest,hashPassword,secret,verifyPassword} from "./security.js";
import {Federation} from "./federation.js";
import {VERSION} from "./protocol.js";
import {UpdateManager} from "./updates.js";
import {storageRouter} from "./storage.js";
import {GatewayError,DeliveryError} from "./errors.js";
import {DeviceService} from "./devices.js";
import {DeviceAccess} from "./access.js";
import {strictJson} from "./wire.js";
import {deliveryPolicy,policySchema} from "./delivery.js";
import {adminMessagingRouter} from "./admin-messaging.js";

const pagination=z.object({after:z.coerce.number().int().min(0).default(0),limit:z.coerce.number().int().min(1).max(100).default(50)});
export function createApp(db:DB,options:{
  setupToken:string;secureCookies?:boolean;publicOrigin?:string;webRoot?:string;federation?:Federation;
  updates?:UpdateManager;maintenance?:()=>boolean;exportDir?:string;testMessenger?:boolean;
}) {
  const app=express(),secureCookies=!!options.secureCookies || !!options.publicOrigin?.startsWith("https:");
  const federation=options.federation ?? new Federation(db),devices=new DeviceService(db,federation);
  const access=new DeviceAccess(db,devices,federation,{origin:options.publicOrigin,testMessenger:options.testMessenger});
  federation.phoneDispatch=(id,operation,body,deadline)=>devices.rpc(id,operation,body,{deadline});
  federation.enrollmentDispatch=(body,context)=>access.enroll(body,context);
  app.locals.devices=devices;app.locals.access=access;app.locals.federation=federation;
  const updates=options.updates ?? new UpdateManager(db,{});
  app.disable("x-powered-by");
  app.use(helmet({strictTransportSecurity:secureCookies ? undefined : false,contentSecurityPolicy:{directives:{
    "default-src":["'self'"],"script-src":["'self'"],"style-src":["'self'"],"img-src":["'self'","blob:","data:"],
    "media-src":["'self'","blob:"],"connect-src":["'self'"],"upgrade-insecure-requests":null,
  }}}));
  app.use("/api",(_req,res,next)=>{res.setHeader("Cache-Control","no-store");next();});
  app.use("/api",(req,res,next)=>{
    if(options.maintenance?.() && req.path!=="/health"){res.status(503).json({error:"Gateway is in update maintenance. Retry later."});return;}
    next();
  });
  app.use("/api",(req,_res,next)=>{
    if(["GET","HEAD","OPTIONS"].includes(req.method)) return next();
    const expectedHeader=req.path.startsWith("/v4/") ? "4" : "1";
    if(req.get("X-Intercom-Request")!==expectedHeader || !req.is("application/json")) return next(new GatewayError(403,"JSON and protocol header required"));
    const expected=options.publicOrigin ?? `${req.protocol}://${req.get("host")}`;
    if(req.get("origin") && req.get("origin")!==expected) return next(new GatewayError(403,"Origin not allowed"));
    next();
  });
  app.use(["/api/setup","/api/admin/login","/api/v4/pairing","/api/v4/invitation","/api/v4/enroll","/api/v4/enrollment-status","/api/v4/session"],rateLimit({windowMs:60000,limit:40,standardHeaders:"draft-8",legacyHeaders:false}));
  app.use("/api/v4",rateLimit({windowMs:60000,limit:240,standardHeaders:"draft-8",legacyHeaders:false}));
  app.use("/api/v4/rpc",express.raw({type:"application/json",limit:"12mb"}));
  app.use(express.raw({type:"application/json",limit:"64kb"}));
  app.use((req,_res,next)=>{
    try {if(Buffer.isBuffer(req.body)) req.body=strictJson(new TextDecoder("utf-8",{fatal:true}).decode(req.body));next();}
    catch {next(new GatewayError(400,"INVALID_JSON"));}
  });
  function session(res:Response) {
    const token=secret();
    db.prepare("DELETE FROM sessions WHERE expires_at<=?").run(Date.now());
    db.prepare("INSERT INTO sessions VALUES (?,?)").run(digest(token),Date.now()+12*3600000);
    res.cookie("intercom_session",token,{httpOnly:true,sameSite:"strict",secure:secureCookies,maxAge:12*3600000,path:"/"});
  }
  const cookie=(req:Request)=>req.headers.cookie?.split(";").map(s=>s.trim()).find(s=>s.startsWith("intercom_session="))?.slice(17);
  app.get("/api/health",(_req,res)=>{db.prepare("SELECT 1").get();res.json({status:"ok",version:VERSION,protocol:4,schema:1});});
  app.get("/api/status",(_req,res)=>res.json({configured:!!setting(db,"password_hash"),testMessenger:!!options.testMessenger,protocol:4}));
  app.post("/api/setup",async(req,res)=>{
    const b=z.object({token:z.string().max(200),household:z.string().trim().min(1).max(80),password:z.string().min(12).max(256)}).strict().parse(req.body);
    if(setting(db,"password_hash")) throw new GatewayError(409,"Gateway is already configured");
    if(digest(b.token)!==digest(options.setupToken)) throw new GatewayError(403,"Invalid setup token");
    const hash=await hashPassword(b.password);
    transaction(db,()=>{
      if(setting(db,"password_hash")) throw new GatewayError(409,"Gateway is already configured");
      setSetting(db,"household",b.household);setSetting(db,"password_hash",hash);
      audit(db,"admin","household.configured",{household:b.household});session(res);
    });res.status(201).json({ok:true});
  });
  app.post("/api/admin/login",async(req,res)=>{
    const b=z.object({password:z.string().max(256)}).strict().parse(req.body),stored=setting(db,"password_hash");
    if(!stored || !await verifyPassword(b.password,stored)) throw new GatewayError(401,"Invalid password");
    transaction(db,()=>{session(res);audit(db,"admin","admin.login");});res.json({ok:true});
  });
  app.use("/api/admin",(req,res,next)=>{
    const token=cookie(req);
    if(!token || !db.prepare("SELECT 1 FROM sessions WHERE token_hash=? AND expires_at>?").get(digest(token),Date.now())) {
      res.status(401).json({error:"Administrator login required"});return;
    }next();
  });
  app.use("/api/admin/devices",access.adminRouter());
  app.use("/api/v4",access.router());
  app.use("/api/admin/federation",federation.adminRouter());
  app.use("/api/admin/updates",updates.router());
  app.use("/api/admin/storage",storageRouter(db,options.exportDir ?? resolve("data/exports")));
  app.use("/api/admin/messaging",adminMessagingRouter(db,devices));
  app.post("/api/admin/logout",(req,res)=>{
    if(cookie(req)) db.prepare("DELETE FROM sessions WHERE token_hash=?").run(digest(cookie(req)!));
    res.clearCookie("intercom_session",{path:"/"});res.json({ok:true});
  });
  app.get("/api/admin/overview",(_req,res)=>res.json({
    household:setting(db,"household"),networkId:setting(db,"network_id"),version:VERSION,
    devices:db.prepare("SELECT count(*) AS total FROM devices WHERE revoked_at IS NULL").get(),
    messages:db.prepare("SELECT count(*) AS total,coalesce(sum(opened_at IS NULL),0) AS unopened,coalesce(sum(length(media)),0) AS mediaBytes FROM messages").get(),
    remoteEnabled:!!db.prepare("SELECT 1 FROM memberships WHERE enabled=1 LIMIT 1").get(),updatesEnabled:!!options.updates,
  }));
  app.get("/api/admin/devices",(_req,res)=>res.json(db.prepare("SELECT id,name,capabilities,scope,created_at,last_seen_at,revoked_at,opened_receipts FROM devices ORDER BY created_at").all().map(d=>({...d,capabilities:JSON.parse(d.capabilities as string)}))));
  app.post("/api/admin/devices/:id/revoke",async(req,res)=>{
    const id=z.uuid().parse(req.params.id);
    if(db.prepare("SELECT 1 FROM devices WHERE id=? AND scope='admin'").get(id))throw new GatewayError(400,"Gateway messaging identity cannot be revoked");
    devices.revoke(id);access.revoke(id);res.json({ok:true,relayCleanup:await federation.revokePhone(id)});
  });
  app.get("/api/admin/delivery-policy",(_req,res)=>res.json(deliveryPolicy(db)));
  app.put("/api/admin/delivery-policy",(req,res)=>{
    const policy=policySchema.parse(req.body);
    transaction(db,()=>{setSetting(db,"delivery_policy",JSON.stringify(policy));federation.policy();audit(db,"admin","delivery.policy_changed",policy);});
    res.json(policy);
  });
  app.get("/api/admin/permissions",(_req,res)=>res.json(db.prepare(`SELECT p.*,coalesce(v.visible,1) AS visible FROM permissions p LEFT JOIN visibility v ON v.source_id=p.source_id AND v.destination_id=p.destination_id`).all()));
  app.put("/api/admin/permissions",(req,res)=>{
    const b=z.object({sourceId:z.uuid(),destinationId:z.uuid(),allowed:z.boolean(),visible:z.boolean().default(true)}).strict().parse(req.body);
    transaction(db,()=>{
      for(const id of [b.sourceId,b.destinationId]) if(!db.prepare("SELECT 1 FROM devices WHERE id=? AND revoked_at IS NULL").get(id)) throw new GatewayError(404,"Active device not found");
      if(db.prepare("SELECT 1 FROM devices WHERE id IN(?,?) AND scope='admin'").get(b.sourceId,b.destinationId))
        throw new GatewayError(400,"Gateway messaging is available to all active devices");
      db.prepare("INSERT INTO permissions VALUES (?,?,?) ON CONFLICT(source_id,destination_id) DO UPDATE SET allowed=excluded.allowed").run(b.sourceId,b.destinationId,Number(b.allowed));
      db.prepare("INSERT INTO visibility VALUES (?,?,?) ON CONFLICT(source_id,destination_id) DO UPDATE SET visible=excluded.visible").run(b.sourceId,b.destinationId,Number(b.visible));
      audit(db,"admin","permission.changed",b);
    });res.json({ok:true});
  });
  app.get("/api/admin/messages",(req,res)=>{
    const {after,limit}=pagination.parse(req.query);
    res.json(db.prepare(`SELECT seq,id,source_id,destination_id,text,media_type,length(media) AS media_bytes,created_at,delivered_at,opened_at,expires_at,canceled_at,purged_at,outcome FROM messages WHERE seq>? ORDER BY seq LIMIT ?`).all(after,limit));
  });
  app.post("/api/admin/messages/cancel",async(req,res)=>{
    const b=z.object({id:z.uuid(),sourceId:z.uuid(),peerId:z.uuid().optional(),direction:z.enum(["in","out"]).optional()}).strict().parse(req.body);
    // Admin may cancel even when the original sender was revoked.
    if(b.peerId && b.direction==="in") {
      transaction(db,()=>{
        db.prepare("UPDATE network_messages SET canceled_at=coalesce(canceled_at,?) WHERE peer_id=? AND direction='in' AND source_id=? AND id=? AND delivered_at IS NULL").run(Date.now(),b.peerId!,b.sourceId,b.id);
        audit(db,"admin","remote_message.canceled",b);
      });res.json({ok:true});
    }
    else if(b.peerId) res.json(await federation.cancel(b.sourceId,b.peerId,b.id,true));
    else {
      transaction(db,()=>{
        db.prepare("UPDATE messages SET canceled_at=coalesce(canceled_at,?) WHERE source_id=? AND id=? AND delivered_at IS NULL").run(Date.now(),b.sourceId,b.id);
        audit(db,"admin","message.canceled",b);
      });res.json({ok:true});
    }
  });
  app.get("/api/admin/messages/:id/media",(req,res)=>{
    const id=z.uuid().parse(req.params.id),sourceId=z.uuid().parse(req.query.sourceId);
    const m=db.prepare("SELECT media_type,media FROM messages WHERE id=? AND source_id=?").get(id,sourceId);
    if(!m?.media) throw new GatewayError(404,"Attachment not found");
    res.type(m.media_type as string).send(Buffer.from(m.media as Uint8Array));
  });
  app.get("/api/admin/audit",(req,res)=>{
    const {after,limit}=pagination.parse(req.query);res.json(db.prepare("SELECT * FROM audit WHERE seq>? ORDER BY seq LIMIT ?").all(after,limit));
  });
  app.use("/api",(_req,res)=>res.status(404).json({error:"API route not found"}));
  const webRoot=options.webRoot ?? resolve("dist/web");
  if(existsSync(webRoot)) {
    app.use(express.static(webRoot));
    app.get(["/","/test-messenger"],(_req,res)=>res.sendFile(resolve(webRoot,"index.html")));
  }
  app.use((error:unknown,_req:Request,res:Response,_next:NextFunction)=>{
    if(error instanceof z.ZodError) {res.status(400).json({error:"INVALID_REQUEST",issues:error.issues.map(i=>i.message)});return;}
    if(error instanceof GatewayError) {res.status(error.status).json({error:error.message,...(error instanceof DeliveryError ? {outcome:error.outcome}: {})});return;}
    const status=(error as {status?:number})?.status;
    if(status===413 || status===400) {res.status(status).json({error:status===413 ? "REQUEST_TOO_LARGE" : "INVALID_JSON"});return;}
    console.error("Gateway operation failed",error instanceof Error ? error.message : "unknown error");
    res.status(503).json({error:"OPERATION_UNCONFIRMED"});
  });
  return app;
}
