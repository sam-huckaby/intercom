/** Ephemeral loopback gateway. Test admin capabilities NEVER ship in server code. */
import {household,headers,device} from "../../server/test/helpers.js";
import {unstable_dev,type Unstable_DevWorker} from "wrangler";
import {deliveryPolicy} from "../../server/src/delivery.js";
import {sha256} from "../../server/src/protocol.js";
import {randomUUID} from "node:crypto";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,resolve,dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {spawn} from "node:child_process";
import express from "express";
const root=resolve(dirname(fileURLToPath(import.meta.url)),"..");
if(!["--java","--kotlin","--swift"].some(flag=>process.argv.includes(flag))) {
  // A fresh gateway/relay per SDK also keeps stress tests below production's
  // per-socket traffic admission limits. Never raise those limits for tests.
  for(const language of ["--java","--kotlin"]) {
    const child=spawn(process.execPath,[resolve(root,"../node_modules/tsx/dist/cli.mjs"),fileURLToPath(import.meta.url),
      ...process.argv.slice(2),language],{cwd:resolve(root,".."),stdio:"inherit"});
    const code=await new Promise<number|null>((yes,no)=>{child.once("error",no);child.once("exit",yes);});
    if(code!==0)throw new Error(`SDK integration failed: ${language}`);
  }
} else {
const h=await household(), capability="/test-"+randomUUID();
const relayTest=process.argv.includes("--relay");
let worker:Unstable_DevWorker|undefined,membershipId:string|undefined;
const sender=relayTest ? await device(h,"Shared sender") : undefined;
let seeded: {id:string;sourceId:string}|undefined;
if(relayTest) {
  process.env.WRANGLER_SEND_METRICS="false";
  worker=await unstable_dev(resolve(root,"../server/relay/src/index.ts"),{config:resolve(root,"../server/relay/wrangler.jsonc"),port:0,local:true,persist:false,logLevel:"error",
    vars:{ENROLLMENT_CODE:"sdk-local-test-only"},experimental:{disableExperimentalWarning:true,watch:false,disableDevRegistry:true}});
  membershipId=(await h.admin.post("/api/admin/federation/memberships").set(headers).send({
    origin:`http://127.0.0.1:${worker.port}`,label:"SDK test",name:"Home",alias:"sdk-"+randomUUID().slice(0,8),enrollmentCode:"sdk-local-test-only",
  }).expect(201)).body.id;
  await h.admin.put("/api/admin/delivery-policy").set(headers).send({...deliveryPolicy(h.db),attachmentBytes:8*1024*1024}).expect(200);
}
const app=express();app.use(capability,express.json());
app.post(capability+"/invitation",async(_req,res)=>{
  const response=await h.admin.post("/api/admin/devices/invitations").set(headers).send(relayTest ? {scope:"phone",membershipId} : {scope:"device"});
  res.status(response.status).json({...response.body,lanUrl:relayTest ? "http://127.0.0.1:1" : origin});
});
app.post(capability+"/approve",async(req,res)=>{
  const rows=(await h.admin.get("/api/admin/devices/enrollments")).body;
  const row=rows.find((e:any)=>(req.body.name ? e.name===req.body.name : e.code===req.body.code)&&!e.approved_at);
  if(!row){res.status(403).end();return;}
  const response=await h.admin.post(`/api/admin/devices/enrollments/${row.id}/approve`).set(headers).send({code:req.body.code,...(sender ? {deviceIds:[sender.id]} : {})});
  res.status(response.status).json(response.body);
});
app.post(capability+"/seed",async(_req,res)=>{
  const phone=h.db.prepare("SELECT id FROM devices WHERE scope='phone' AND revoked_at IS NULL ORDER BY rowid DESC LIMIT 1").get();
  if(!sender||!phone){res.status(400).end();return;}
  const bytes=Buffer.alloc(5*1024*1024,7),id=randomUUID();
  await sender.rpc("message.send",{id,destination:{deviceId:phone.id},text:"While phone sleeps",attachment:{mime:"image/png",size:bytes.length,sha256:sha256(bytes),base64:bytes.toString("base64url")}});
  seeded={id,sourceId:sender.id};res.json(seeded);
});
app.post(capability+"/receipt",async(_req,res)=>{res.json(await sender!.rpc("message.status",seeded!));});
app.use(h.app);
const server=app.listen(0,"127.0.0.1");
await new Promise<void>(r=>server.once("listening",r));
const origin=`http://127.0.0.1:${(server.address() as any).port}`;
const dir=await mkdtemp(join(process.env.TMPDIR??tmpdir(),"intercom-sdk-"));
try {
  const config=join(dir,"config.json");
  await writeFile(config,JSON.stringify({origin,capability,relay:relayTest}),{mode:0o600});
  const command=process.argv.includes("--swift")
    ? ["protocol/test-swift-simulator.sh",config]
    : ["gradlew",...(process.argv.includes("--kotlin") ? [":kotlin:integration"] : process.argv.includes("--java") ? [":java:integration"] : [":java:integration",":kotlin:integration"]),`-Pconfig=${config}`,"--no-daemon"];
  const child=spawn("bash",command,{cwd:root,stdio:"inherit"});
  const status=await new Promise<number|null>((yes,no)=>{child.once("error",no);child.once("exit",yes);});
  if(status!==0)process.exitCode=1;
}finally{await new Promise<void>(r=>server.close(()=>r()));await h.close();await worker?.stop();await rm(dir,{recursive:true,force:true});}
}
