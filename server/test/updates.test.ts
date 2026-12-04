import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, randomUUID } from "node:crypto";
import { mkdtemp, mkdir, readFile, writeFile, rm, copyFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { DatabaseSync } from "node:sqlite";
import * as tar from "tar";
import request from "supertest";
import { verifyRelease, type Release, type SignedRelease } from "../src/releases.js";
import { sha256 } from "../src/protocol.js";
import { UpdateSupervisor, extractRelease } from "../src/update-agent.js";
import { openDatabase } from "../src/database.js";
import { createApp } from "../src/app.js";
import { UpdateManager } from "../src/updates.js";

const headers = { "X-Intercom-Request":"1","Content-Type":"application/json" };
function signed(release:Release,key:string):SignedRelease {
  const body = JSON.stringify(release);
  const keys=JSON.parse(key) as { ed:string;pq:string };
  return { payload:Buffer.from(body).toString("base64url"),signature:sign(null,Buffer.from(body),keys.ed).toString("base64url"),pqSignature:sign(null,Buffer.from(body),keys.pq).toString("base64url") };
}
function release(url:string,bytes:Buffer,version="0.3.1",sequence=4):Release {
  return { version,sequence,protocol:4,nodeMajor:24,database:{ schema:1 },
    changelog:"Security and delivery improvements.",artifacts:[{ platform:"linux-arm64",url,sha256:sha256(bytes),bytes:bytes.length }] };
}
async function fixture() {
  const root = await mkdtemp(join(tmpdir(),"intercom-updates-")),pair = generateKeyPairSync("ed25519"),pq=generateKeyPairSync("ml-dsa-65");
  const privateKey = JSON.stringify({ ed:pair.privateKey.export({ format:"pem",type:"pkcs8" }).toString(),pq:pq.privateKey.export({ format:"pem",type:"pkcs8" }).toString() });
  const publicKey = JSON.stringify({ v:4,ed:pair.publicKey.export({ format:"der",type:"spki" }).toString("base64url"),pq:pq.publicKey.export({ format:"der",type:"spki" }).toString("base64url") });
  const keyFile = join(root,"publisher.pub");await writeFile(keyFile,publicKey);
  const bodies = new Map<string,Buffer>();
  const server = createServer((req,res) => {
    const body = bodies.get(req.url!);
    if (!body) { res.writeHead(404);res.end();return; }
    res.end(body);
  }).listen(0,"127.0.0.1");
  await new Promise<void>(resolve => server.once("listening",resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  async function close() { await new Promise<void>(resolve => server.close(() => resolve()));await rm(root,{ recursive:true,force:true }); }
  return { root,privateKey,publicKey,keyFile,bodies,url,close };
}
async function fakeRelease(path:string,version:string,fail = false) {
  await mkdir(join(path,"server/dist"),{ recursive:true });
  await writeFile(join(path,"package.json"),JSON.stringify({ type:"module" }));
  await writeFile(join(path,"server/dist/main.js"),`
    import http from 'node:http';
    import fs from 'node:fs';
    import {DatabaseSync} from 'node:sqlite';
    const db=new DatabaseSync(process.env.INTERCOM_DB);
    ${fail ? "db.prepare(\"INSERT INTO settings VALUES ('failed_candidate','yes')\").run();process.exit(1);" : ""}
    const server=http.createServer((req,res)=>{
      if(req.url==='/api/health'){res.setHeader('Content-Type','application/json');res.end(JSON.stringify({status:'ok',version:'${version}',schema:1}));}
      else if(process.env.INTERCOM_MAINTENANCE_FILE && fs.existsSync(process.env.INTERCOM_MAINTENANCE_FILE)){res.writeHead(503);res.end();}
      else {res.end('ready');}
    }).listen(Number(process.env.PORT),'127.0.0.1');
    process.on('SIGTERM',()=>server.close(()=>{db.close();process.exit(0)}));
  `);
}
async function unusedPort() {
  const server = createServer().listen(0,"127.0.0.1");await new Promise<void>(resolve => server.once("listening",resolve));
  const port = (server.address() as AddressInfo).port;
  await new Promise<void>(resolve => server.close(() => resolve()));return port;
}
test("release signatures reject modifications and untrusted publishers",async () => {
  const f = await fixture();
  try {
    const r = release(`${f.url}/artifact`,Buffer.from("archive")),valid = signed(r,f.privateKey);
    assert.equal(verifyRelease(valid,f.publicKey).release.version,"0.3.1");
    assert.throws(() => verifyRelease({ ...valid,pqSignature:"" },f.publicKey));
    assert.throws(() => verifyRelease({ ...valid,signature:"" },f.publicKey));
    assert.throws(() => verifyRelease({ ...valid,payload:Buffer.from(JSON.stringify({ ...r,changelog:"tampered" })).toString("base64") },f.publicKey));
    const other = generateKeyPairSync("ed25519").publicKey.export({ format:"pem",type:"spki" }).toString();
    assert.throws(() => verifyRelease(valid,other));
  } finally { await f.close(); }
});

test("checking the release feed never creates an install request; administrator approval is required",async t => {
  const f = await fixture();t.after(() => f.close());
  const db = openDatabase(":memory:");t.after(() => db.close());
  f.bodies.set("/release.json",Buffer.from(JSON.stringify(signed(release(`${f.url}/artifact`,Buffer.from("archive")),f.privateKey))));
  const updateDir = join(f.root,"updates");
  const updates = new UpdateManager(db,{ feedUrl:`${f.url}/release.json`,publicKeyFile:f.keyFile,updateDir,allowHttp:true });
  const app = createApp(db,{ setupToken:"setup",updates });
  await request(app).post("/api/admin/updates/check").set(headers).send({}).expect(401);
  const admin = request.agent(app);
  await admin.post("/api/setup").set(headers).send({ token:"setup",household:"House",password:"a-secure-password" }).expect(201);
  await admin.post("/api/admin/updates/check").set(headers).send({}).expect(200);
  await assert.rejects(() => readFile(join(updateDir,"requests/pending.json")));
  await admin.post("/api/admin/updates/install").set(headers).send({ sequence:4 }).expect(400);
  // A Linux image must not be offered for installation on a macOS gateway.
  if (process.platform !== "linux") await admin.post("/api/admin/updates/install").set(headers).send({ sequence:4,confirm:true }).expect(409);
  else if (process.arch === "arm64") {
    await admin.post("/api/admin/updates/install").set(headers).send({ sequence:4,confirm:true }).expect(202);
    assert.ok(await readFile(join(updateDir,"requests/pending.json")));
    await admin.post("/api/admin/updates/install").set(headers).send({ sequence:4,confirm:true }).expect(409);
  }
});

test("managed supervisor installs verified releases and restores the database after a failed candidate",async t => {
  const f = await fixture();
  const dbPath = join(f.root,"gateway.sqlite"),db = openDatabase(dbPath);db.close();
  const initial = join(f.root,"initial");await fakeRelease(initial,"0.3.0");
  const config = { root:join(f.root,"updates"),dbPath,keyFile:f.keyFile,port:await unusedPort(),allowHttp:true,targetPlatform:"linux-arm64" as const };
  const supervisor = new UpdateSupervisor(config);
  t.after(async () => { await supervisor.shutdown();await f.close(); });
  await supervisor.initialize(initial);
  const next = join(f.root,"next");await fakeRelease(next,"0.3.1");
  const archive = join(f.root,"next.tar.gz");
  await tar.c({ file:archive,cwd:next,gzip:true },["server","package.json"]);
  const bytes = await readFile(archive);f.bodies.set("/next",bytes);
  await supervisor.install(signed(release(`${f.url}/next`,bytes),f.privateKey));
  const state = JSON.parse(await readFile(join(config.root,"state.json"),"utf8"));
  assert.equal(state.version,"0.3.1");
  assert.equal(JSON.parse(await readFile(join(config.root,"status.json"),"utf8")).status,"ready");
  await assert.rejects(() => supervisor.install(signed(release(`${f.url}/next`,bytes),f.privateKey)),/Downgrade|replayed/);
  const broken = join(f.root,"broken");await fakeRelease(broken,"0.3.2",true);
  const badArchive = join(f.root,"broken.tar.gz");
  await tar.c({ file:badArchive,cwd:broken,gzip:true },["server","package.json"]);
  const badBytes = await readFile(badArchive);f.bodies.set("/broken",badBytes);
  await assert.rejects(() => supervisor.install(signed(release(`${f.url}/broken`,badBytes,"0.3.2",5),f.privateKey)));
  const restored = new DatabaseSync(dbPath);
  try {
    assert.equal(restored.prepare("PRAGMA user_version").get()!.user_version,1);
    assert.equal(restored.prepare("SELECT 1 FROM settings WHERE key='failed_candidate'").get(),undefined);
  } finally { restored.close(); }
  assert.equal(JSON.parse(await readFile(join(config.root,"state.json"),"utf8")).version,"0.3.1");
});

test("artifact extraction refuses symlinks rather than trusting archive paths",async () => {
  const f = await fixture();
  try {
    const source = join(f.root,"unsafe");await mkdir(join(source,"server"),{ recursive:true });
    await (await import("node:fs/promises")).symlink("/etc",join(source,"server/outside"));
    const archive = join(f.root,"unsafe.tar.gz");await tar.c({ file:archive,cwd:source,gzip:true },["server"]);
    await assert.rejects(() => extractRelease(archive,join(f.root,"extract")),/Unsafe/);
  } finally { await f.close(); }
});

test("a journaled interrupted activation restores its matching snapshot before serving",async t => {
  const f = await fixture();
  const dbPath = join(f.root,"gateway.sqlite"),initial = join(f.root,"initial"),root = join(f.root,"updates");
  const db = openDatabase(dbPath);
  db.prepare("INSERT INTO settings VALUES ('important','preserve me')").run();db.close();
  const snapshot = join(f.root,"snapshot.sqlite");await copyFile(dbPath,snapshot);
  const interrupted = new DatabaseSync(dbPath);interrupted.prepare("DELETE FROM settings WHERE key='important'").run();interrupted.close();
  await fakeRelease(initial,"0.3.0");await mkdir(root);
  await writeFile(join(root,"state.json"),JSON.stringify({
    active:initial,version:"0.3.0",sequence:3,pending:{
      previous:initial,previousVersion:"0.3.0",previousSequence:3,backup:snapshot,candidate:join(f.root,"candidate"),
    },
  }));
  const supervisor = new UpdateSupervisor({ root,dbPath,keyFile:f.keyFile,port:await unusedPort() });
  t.after(async () => { await supervisor.shutdown();await f.close(); });
  await supervisor.initialize(initial);
  const restored = new DatabaseSync(dbPath);
  try {
    assert.equal(restored.prepare("PRAGMA user_version").get()!.user_version,1);
    assert.equal(restored.prepare("SELECT value FROM settings WHERE key='important'").get()!.value,"preserve me");
  } finally { restored.close(); }
  assert.equal(JSON.parse(await readFile(join(root,"state.json"),"utf8")).pending,undefined);
});

test("maintenance blocks mutations before authentication and archival",async t => {
  const db = openDatabase(":memory:");t.after(() => db.close());
  const app = createApp(db,{ setupToken:randomUUID(),maintenance:() => true });
  await request(app).post("/api/setup").set(headers).send({}).expect(503);
  await request(app).get("/api/health").expect(200);
  assert.equal(db.prepare("SELECT count(*) AS n FROM audit").get()!.n,0);
});
