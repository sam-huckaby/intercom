import { spawn, type ChildProcess } from "node:child_process";
import { backup, DatabaseSync } from "node:sqlite";
import { createHash, randomUUID } from "node:crypto";
import { createWriteStream } from "node:fs";
import { mkdir, readFile, writeFile, rename, rm, stat, statfs, access } from "node:fs/promises";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { pipeline } from "node:stream/promises";
import { Readable, Transform } from "node:stream";
import * as tar from "tar";
import { verifyRelease, validateDownloadUrl, newer, type Release, type SignedRelease } from "./releases.js";
import { VERSION } from "./protocol.js";

type Config = {
  root:string;dbPath:string;keyFile:string;port:number;allowHttp?:boolean;
  // Dependency injection for architecture-independent supervisor tests; never read from API/env.
  targetPlatform?:"linux-arm64"|"linux-x64";
};
type State = {
  active:string;version:string;sequence:number;
  pending?:{ previous:string;previousVersion:string;previousSequence:number;backup:string;candidate:string };
};
const exists = async (path:string) => { try { await access(path); return true; } catch { return false; } };
async function atomicJson(path:string,value:unknown) {
  await mkdir(dirname(path),{ recursive:true,mode:0o700 });
  const temp = `${path}.${randomUUID()}.tmp`;
  await writeFile(temp,JSON.stringify(value),{ mode:0o600 }); await rename(temp,path);
}
export async function extractRelease(archive:string,destination:string) {
  let bytes = 0, entries = 0;
  let invalid = false;
  await tar.t({ file:archive,onReadEntry(entry) {
    const path = entry.path;
    if (++entries > 20000 || (bytes += entry.size) > 512*1024*1024) invalid = true;
    if (!["File","Directory"].includes(entry.type) || path.startsWith("/") || path.includes("\\") || path.split("/").some(p => p === ".." || p === ".")
      || !["server","node_modules","package.json","package-lock.json"].some(p => path === p || path.startsWith(`${p}/`))) invalid = true;
  } });
  if (invalid) throw new Error("Unsafe or oversized release archive");
  await mkdir(destination,{ recursive:true,mode:0o700 });
  await tar.x({ file:archive,cwd:destination,strict:true,noChmod:true,preserveOwner:false });
  if (!await exists(join(destination,"server/dist/main.js"))) throw new Error("Release entrypoint missing");
}
async function downloadArtifact(release:Release,config:Config,destination:string) {
  const artifact = release.artifacts.find(a => a.platform === (config.targetPlatform ?? `${process.platform}-${process.arch}`));
  if (!artifact) throw new Error("Release has no artifact for this platform");
  validateDownloadUrl(artifact.url,config.allowHttp);
  const response = await fetch(artifact.url,{ redirect:"error",signal:AbortSignal.timeout(10*60_000) });
  if (!response.ok || !response.body) throw new Error("Artifact download failed");
  const hash = createHash("sha256"); let length = 0;
  const check = new Transform({ transform(chunk:Buffer,_encoding,callback) {
    length += chunk.length;
    if (length > artifact.bytes) { callback(new Error("Artifact exceeds signed size")); return; }
    hash.update(chunk); callback(null,chunk);
  } });
  const reader = response.body.getReader();
  async function* chunks() {
    try { for (;;) { const part = await reader.read(); if (part.done) break; yield part.value; } }
    finally { await reader.cancel(); }
  }
  await pipeline(Readable.from(chunks()),check,createWriteStream(destination,{ flags:"wx",mode:0o600 }));
  if (length !== artifact.bytes || hash.digest("hex") !== artifact.sha256) throw new Error("Artifact checksum/size mismatch");
}
export class UpdateSupervisor {
  private child?:ChildProcess;
  private shuttingDown = false;
  private updating = false;
  private state!:State;
  private timer?:NodeJS.Timeout;
  constructor(private config:Config) {}
  private path(name:string) { return join(this.config.root,name); }
  private async status(status:string,message?:string,version?:string) {
    await atomicJson(this.path("status.json"),{ status,message,version,at:Date.now() });
  }
  private async save() { await atomicJson(this.path("state.json"),this.state); }
  async initialize(initialRelease:string) {
    await mkdir(this.path("requests"),{ recursive:true,mode:0o700 });
    this.state = await exists(this.path("state.json")) ? JSON.parse(await readFile(this.path("state.json"),"utf8")) : { active:resolve(initialRelease),version:VERSION,sequence:3 };
    if (this.state.pending) await this.recover();
    await this.save();
    await rm(this.path("maintenance"),{ force:true });
    await this.launch(this.state.active,false);
    await this.status("ready",undefined,this.state.version);
  }
  private async launch(release:string,probation:boolean) {
    const child = spawn(process.execPath,[join(release,"server/dist/main.js")],{
      cwd:join(release,"server"),stdio:"inherit",
      env:{ ...process.env,INTERCOM_DB:this.config.dbPath,PORT:String(this.config.port),
        INTERCOM_UPDATE_DIR:this.config.root,INTERCOM_RELEASE_PUBLIC_KEY_FILE:this.config.keyFile,
        INTERCOM_MAINTENANCE_FILE:probation ? this.path("maintenance") : "" },
    });
    this.child = child;
    child.on("error",error => { console.error("Gateway child failed:",error.message); });
    child.on("exit",() => {
      if (!this.shuttingDown && !this.updating) {
        this.timer = setTimeout(() => { void this.launch(this.state.active,false).catch(() => this.status("failed","Gateway restart failed")); },3000);
      }
    });
  }
  private async stopChild() {
    const child = this.child; if (!child || child.exitCode !== null || child.signalCode) return;
    await new Promise<void>(resolve => {
      const kill = setTimeout(() => child.kill("SIGKILL"),15_000);
      child.once("exit",() => { clearTimeout(kill); resolve(); }); child.kill("SIGTERM");
    });
    this.child = undefined;
  }
  private async healthy(version:string,schema:number) {
    for (let i=0;i<30;i++) {
      if (this.child?.exitCode !== null) throw new Error("Candidate exited during startup");
      try {
        const response = await fetch(`http://127.0.0.1:${this.config.port}/api/health`,{ signal:AbortSignal.timeout(1000) });
        const health = await response.json() as { status:string;version:string;schema:number };
        if (response.ok && health.status === "ok" && health.version === version && health.schema === schema) return;
      } catch { /* Wait for candidate listener. */ }
      await new Promise(resolve => setTimeout(resolve,500));
    }
    throw new Error("Candidate failed health/version/schema checks");
  }
  private async recover() {
    const pending = this.state.pending;
    if (!pending) return;
    await this.status("recovering","Restoring previous release and database");
    await this.stopChild();
    // Only these exact SQLite sidecars belong to this managed database.
    await rm(`${this.config.dbPath}-wal`,{ force:true }); await rm(`${this.config.dbPath}-shm`,{ force:true });
    const restore = `${this.config.dbPath}.restore`;
    await pipeline((await import("node:fs")).createReadStream(pending.backup),createWriteStream(restore,{ mode:0o600 }));
    await rename(restore,this.config.dbPath);
    this.state = { active:pending.previous,version:pending.previousVersion,sequence:pending.previousSequence };
    await this.save(); await rm(this.path("maintenance"),{ force:true });
  }
  async install(signed:SignedRelease) {
    if (this.updating) throw new Error("Update already running");
    this.updating = true;
    let staging:string | undefined;
    try {
      const { release } = verifyRelease(signed,await readFile(this.config.keyFile,"utf8"));
      if (!newer(release,this.state.version,this.state.sequence)) throw new Error("Downgrade or replayed release rejected");
      await this.status("installing","Downloading and verifying signed release",release.version);
      const releaseDir = this.path(`releases/${release.sequence}-${release.version}`);
      if (await exists(releaseDir)) throw new Error("Release directory already exists");
      staging = this.path(`staging/${randomUUID()}`);
      await mkdir(staging,{ recursive:true,mode:0o700 });
      const artifact = join(staging,"release.tar.gz");
      const disk = await statfs(this.config.root);
      const dbBytes = (await stat(this.config.dbPath)).size;
      if (Number(disk.bavail)*Number(disk.bsize) < 800*1024*1024 + 2*dbBytes) throw new Error("Insufficient free space for update and recovery");
      await downloadArtifact(release,this.config,artifact);
      await extractRelease(artifact,join(staging,"release"));
      await mkdir(dirname(releaseDir),{ recursive:true,mode:0o700 });
      await rename(join(staging,"release"),releaseDir);
      // Quiesce before snapshot; candidate cannot accept messages during probation.
      await writeFile(this.path("maintenance"),"update",{ mode:0o600 });
      await this.stopChild();
      const db = new DatabaseSync(this.config.dbPath);
      const schema = (db.prepare("PRAGMA user_version").get() as { user_version:number }).user_version;
      if (schema!==release.database.schema) { db.close();throw new Error("Unsupported database schema"); }
      const backupFile = this.path(`backups/${Date.now()}-${this.state.sequence}.sqlite`);
      await mkdir(dirname(backupFile),{ recursive:true,mode:0o700 });
      try { await backup(db,backupFile); } finally { db.close(); }
      this.state.pending = { previous:this.state.active,previousVersion:this.state.version,previousSequence:this.state.sequence,backup:backupFile,candidate:releaseDir };
      await this.save();
      await this.status("checking","Checking candidate in maintenance mode",release.version);
      await this.launch(releaseDir,true);
      await this.healthy(release.version,release.database.schema);
      // Write installed sequence while the application is still read-only.
      const candidateDb = new DatabaseSync(this.config.dbPath);
      try { candidateDb.prepare("INSERT INTO settings VALUES ('installed_release_sequence',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(String(release.sequence)); }
      finally { candidateDb.close(); }
      this.state = { active:releaseDir,version:release.version,sequence:release.sequence };
      await this.save();
      await rm(this.path("maintenance"),{ force:true });
      await this.status("ready","Update installed",release.version);
    } catch (error) {
      if (this.state.pending) await this.recover();
      await rm(this.path("maintenance"),{ force:true });
      if (!this.shuttingDown && (!this.child || this.child.exitCode !== null || this.child.signalCode)) await this.launch(this.state.active,false);
      await this.status("failed",error instanceof Error ? error.message : "Update failed",this.state.version);
      throw error;
    } finally {
      this.updating = false;
      if (staging) await rm(staging,{ recursive:true,force:true });
    }
  }
  async run() {
    const pending = this.path("requests/pending.json"), working = this.path("requests/working.json");
    // Interrupted approval is not automatically retried; an interrupted activation recovers in initialize().
    if (await exists(working)) { await rm(working); await this.status("failed","Interrupted update; review and approve again",this.state.version); }
    while (!this.shuttingDown) {
      if (await exists(pending)) {
        await rename(pending,working);
        try {
          if ((await stat(working)).size > 128000) throw new Error("Update request exceeds limits");
          await this.install(JSON.parse(await readFile(working,"utf8")));
        } catch (error) { console.error("Update rejected:",error instanceof Error ? error.message : "unknown"); }
        finally { await rm(working,{ force:true }); }
      }
      await new Promise(resolve => setTimeout(resolve,1000));
    }
  }
  async shutdown() { this.shuttingDown = true; clearTimeout(this.timer); await this.stopChild(); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.umask(0o077);
  const root = process.env.INTERCOM_UPDATE_DIR,dbPath = process.env.INTERCOM_DB,keyFile = process.env.INTERCOM_RELEASE_PUBLIC_KEY_FILE;
  if (!root || !dbPath || !keyFile) throw new Error("Managed updater requires INTERCOM_UPDATE_DIR, INTERCOM_DB and INTERCOM_RELEASE_PUBLIC_KEY_FILE");
  const supervisor = new UpdateSupervisor({ root:resolve(root),dbPath:resolve(dbPath),keyFile:resolve(keyFile),port:Number(process.env.PORT ?? 3210),allowHttp:process.env.INTERCOM_ALLOW_LOCAL_HTTP === "true" });
  await supervisor.initialize(process.env.INTERCOM_INITIAL_RELEASE ?? resolve(dirname(fileURLToPath(import.meta.url)),"../.."));
  for (const signal of ["SIGTERM","SIGINT"]) process.once(signal,() => { void supervisor.shutdown().then(() => process.exit(0)); });
  await supervisor.run();
}
