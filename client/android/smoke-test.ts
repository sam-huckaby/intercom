/**
 * Emulator-only UI smoke test against a disposable in-memory gateway.
 * Run from client/: npx tsx android/smoke-test.ts emulator-5580
 * Requires a built APK and a fresh, disposable emulator; never uses a real gateway.
 */
import assert from "node:assert/strict";
import {execFile} from "node:child_process";
import {promisify} from "node:util";
import {mkdir,writeFile} from "node:fs/promises";
import {resolve} from "node:path";
import {randomUUID} from "node:crypto";
import {household,device,headers} from "../../server/test/helpers.js";

const exec=promisify(execFile);
const serial=process.argv[2];
assert.ok(/^emulator-\d+$/.test(serial??""),"Pass a disposable emulator serial, never a physical device");
const adb=resolve(process.env.ANDROID_HOME??`${process.env.HOME}/Library/Android/sdk`,"platform-tools/adb");
const release=process.argv[3]==="--release";
assert.ok(!process.argv[3] || release,"Optional argument: --release");
const pkg=release ? "com.samhuckaby.intercom" : "com.samhuckaby.intercom.debug";
const apk=release ? "android/app/build/outputs/apk/release/com.samhuckaby.intercom_1.apk" : "android/build/outputs/apk/debug/android-debug.apk";
async function command(...args:string[]) {
  return (await exec(adb,["-s",serial,...args],{maxBuffer:8*1024*1024})).stdout;
}
async function nodes() {
  await command("shell","uiautomator","dump","/sdcard/intercom-ui.xml");
  const xml=await command("shell","cat","/sdcard/intercom-ui.xml");
  return [...xml.matchAll(/<node\b([^>]+)>/g)].map(match=>{
    const attrs=Object.fromEntries([...match[1].matchAll(/([\w-]+)="([^"]*)"/g)].map(m=>[m[1],m[2]
      .replaceAll("&amp;","&").replaceAll("&quot;",'"').replaceAll("&#10;","\n")]));
    return attrs;
  });
}
async function waitFor(predicate:(n:Record<string,string>)=>boolean) {
  const deadline=Date.now()+45_000;
  do {
    const all=await nodes(),node=all.find(predicate);
    if(node)return node;
  }while(Date.now()<deadline);
  throw new Error("UI assertion timed out: "+predicate.toString()+"\n"+JSON.stringify(await nodes()));
}
const text=(value:string)=>waitFor(n=>n.text===value);
async function tap(node:Record<string,string>) {
  const bounds=node.bounds.match(/\d+/g)!.map(Number);
  await command("shell","input","tap",String((bounds[0]+bounds[2])/2),String((bounds[1]+bounds[3])/2));
}
async function type(node:Record<string,string>,value:string) {
  await tap(node);
  if(node["content-desc"])await waitFor(n=>n["content-desc"]===node["content-desc"]&&n.focused==="true");
  await command("shell","input","text",value.replaceAll(" ","%s"));
  // InputMethodManager can report mInputShown=true even when a hardware
  // keyboard suppresses its surface. Back in that state closes the Activity.
  const windows=await command("shell","dumpsys","window","windows");
  const ime=windows.split(/(?=  Window #\d+ Window\{)/).find(w=>/^  Window #\d+ Window\{[^\n]* InputMethod\}:/.test(w));
  if(ime?.includes("isVisible=true") && ime.includes("mHasSurface=true"))
    await command("shell","input","keyevent","KEYCODE_BACK");
  if(node["content-desc"])await waitFor(n=>n["content-desc"]===node["content-desc"]&&n.text===value);
}
async function screenshot(name:string) {
  const {stdout}=await exec(adb,["-s",serial,"exec-out","screencap","-p"],{encoding:"buffer",maxBuffer:16*1024*1024});
  await mkdir("android/build/screenshots",{recursive:true});
  await writeFile(`android/build/screenshots/${name}.png`,stdout);
}
const h=await household();
const sibling=await device(h,"Office");
const server=h.app.listen(0,"127.0.0.1");
await new Promise<void>(r=>server.once("listening",r));
const port=(server.address() as {port:number}).port;
try {
  await command("reverse",`tcp:${port}`,`tcp:${port}`);
  await command("shell","wm","size","960x480");
  await command("shell","wm","density","160");
  await command("shell","settings","put","secure","show_ime_with_hard_keyboard","0");
  // Release app data cannot be inspected with run-as; require no prior package
  // instead of treating an inspection failure as evidence of a fresh install.
  const installed=await command("shell","pm","list","packages",pkg);
  assert.ok(!installed.split(/\r?\n/).includes(`package:${pkg}`),"Use a fresh disposable emulator; this package is already installed");
  await command("install",apk);
  await command("shell","am","start","-n",`${pkg}/family.intercom.android.MainActivity`);
  await text("A little closer.");
  await screenshot("setup-960x480");
  await type(await waitFor(n=>n["content-desc"]==="Gateway address"),`127.0.0.1:${port}`);
  await type(await waitFor(n=>n["content-desc"]==="Device name"),"Kitchen Show");
  await tap(await text("Use HTTP on my trusted private network"));
  // The setup form scrolls on smaller screens.
  await command("shell","input","swipe","800","370","800","100","300");
  await tap(await text("Request access"));
  const codeNode=await waitFor(n=>n["content-desc"]?.startsWith("Pairing code ")===true);
  const code=codeNode["content-desc"].replace(/\D/g,"");
  assert.equal(code.length,6);
  const pending=(await h.admin.get("/api/admin/devices/enrollments").expect(200)).body.find((r:any)=>r.name==="Kitchen Show");
  assert.equal(pending.code,null);
  const approval=await h.admin.post(`/api/admin/devices/enrollments/${pending.id}/approve`).set(headers).send({code}).expect(200);
  const androidId=approval.body.deviceId;
  const advertised=JSON.parse(h.db.prepare("SELECT capabilities FROM devices WHERE id=?").get(androidId)!.capabilities as string);
  assert.deepEqual(Object.keys(advertised).filter(k=>advertised[k]).sort(),["composeText","displayText"]);
  await screenshot("pairing-960x480");
  await tap(await text("Continue after approval"));
  await text("Conversations");
  await screenshot("conversations-960x480");
  await tap(await text("Office"));
  const composer=await waitFor(n=>n["content-desc"]==="Message");
  await type(composer,"Hello from the Show");
  await command("shell","input","keyevent","KEYCODE_ENTER");
  await text("Hello from the Show");
  const inbox=await sibling.rpc("inbox.list");
  const outgoing=inbox.items.find((m:any)=>m.text==="Hello from the Show");
  assert.ok(outgoing,"Android sent through the signed SDK");
  await sibling.rpc("message.acknowledge",{id:outgoing.id,sourceId:androidId,status:"delivered"});
  await text("Delivered");
  const incomingId=randomUUID();
  await sibling.rpc("message.send",{id:incomingId,destination:{deviceId:androidId},text:"Hello from Office"});
  await text("Hello from Office");
  const all=await nodes();
  assert.ok(all.findIndex(n=>n.text==="Hello from the Show") < all.findIndex(n=>n.text==="Hello from Office"),"Newest message is below the older message");
  assert.ok(all.some(n=>n.text.includes("You")&&n.text.includes("·")),"Per-message sent time is visible");
  assert.ok(!all.some(n=>/attach/i.test(n["content-desc"]??"")),"No attachment affordance");
  await screenshot("conversation-960x480");
  await tap(await text("‹ Back"));
  const search=await waitFor(n=>n["content-desc"]==="Search conversations");
  await type(search,"garage");
  assert.ok(!(await nodes()).some(n=>n.text==="Office"),"Search filters by name");
  await command("shell","am","force-stop",pkg);
  const queuedId=randomUUID();
  await sibling.rpc("message.send",{id:queuedId,destination:{deviceId:androidId},text:"Waiting while the Show was closed"});
  assert.equal((await sibling.rpc("message.status",{id:queuedId,sourceId:sibling.id})).delivery,"pending");
  await command("shell","am","start","-n",`${pkg}/family.intercom.android.MainActivity`);
  await tap(await text("Office"));
  await text("Hello from the Show");
  await text("Hello from Office");
  await text("Waiting while the Show was closed");
  const devices=Number(h.db.prepare("SELECT count(*) AS n FROM devices").get()!.n);
  assert.equal(devices,2,"Process restart retained the original identity");
  await command("shell","wm","size","1280x800");
  await text("Hello from Office");
  await screenshot("conversation-1280x800");
  const delivered=await sibling.rpc("message.status",{id:incomingId,sourceId:sibling.id});
  assert.equal(delivered.delivery,"delivered","Android durably received before acknowledging");
  console.log("Android emulator smoke passed: pairing, Keystore storage, search, bidirectional signed messaging, timestamps, delivery receipts, process restart, 960×480 and 1280×800.");
} catch(error) {
  await screenshot("failure").catch(()=>{});
  throw error;
} finally {
  await command("shell","am","force-stop",pkg).catch(()=>{});
  await command("reverse","--remove",`tcp:${port}`).catch(()=>{});
  server.closeAllConnections();
  await new Promise<void>(r=>server.close(()=>r()));
  await h.close();
}
