import { Router } from "express";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { z } from "zod";
import { audit, setting, setSetting, transaction, type DB } from "./database.js";
import { boundedBody } from "./federation.js";
import { newer, validateDownloadUrl, verifyRelease } from "./releases.js";

export class UpdateManager {
  constructor(private db:DB,private config: { feedUrl?:string;publicKeyFile?:string;updateDir?:string;allowHttp?:boolean }) {}
  private verify(value:unknown) {
    if (!this.config.publicKeyFile) throw new Error("No release verification key configured on this gateway");
    return verifyRelease(value,readFileSync(this.config.publicKeyFile,"utf8"));
  }
  private updaterState() {
    if (!this.config.updateDir) return null;
    const file = join(this.config.updateDir,"status.json");
    try {
      if (!existsSync(file)) return null;
      const input = JSON.parse(readFileSync(file,"utf8"));
      return z.object({ status:z.string(),version:z.string().optional(),message:z.string().optional(),at:z.number() }).parse(input);
    } catch { return { status:"unknown",message:"Updater status unavailable",at:Date.now() }; }
  }
  router() {
    const router = Router();
    router.get("/",(_req,res) => {
      let available = null;
      const stored = setting(this.db,"available_release");
      try { if (stored) available = this.verify(JSON.parse(stored)).release; } catch { /* Invalid or rotated trust root: never offer cached release. */ }
      res.json({
        configured:!!this.config.feedUrl && !!this.config.publicKeyFile,
        installationEnabled:!!this.config.updateDir && !!this.config.publicKeyFile,
        available,lastChecked:setting(this.db,"release_last_checked") ?? null,
        updater:this.updaterState(),
        pending:!!this.config.updateDir && existsSync(join(this.config.updateDir,"requests","pending.json")),
      });
    });
    router.post("/check",async (_req,res) => {
      if (!this.config.feedUrl) { res.status(409).json({ error:"Release feed is not configured on this host" }); return; }
      validateDownloadUrl(this.config.feedUrl,this.config.allowHttp);
      const response = await fetch(this.config.feedUrl,{ redirect:"error",signal:AbortSignal.timeout(30_000) });
      if (!response.ok) { await response.body?.cancel(); throw new Error("Release feed unavailable"); }
      const { signed,release } = this.verify(JSON.parse(await boundedBody(response,128000)));
      const seq = Number(setting(this.db,"installed_release_sequence") ?? 3);
      const available = newer(release,undefined,seq);
      transaction(this.db,() => {
        if (available) setSetting(this.db,"available_release",JSON.stringify(signed));
        else this.db.prepare("DELETE FROM settings WHERE key='available_release'").run();
        setSetting(this.db,"release_last_checked",String(Date.now()));
        audit(this.db,"admin","software.checked",{ version:release.version,available });
      });
      res.json({ available:available ? release : null });
    });
    router.post("/install",(req,res) => {
      const body = z.object({ sequence:z.number().int().positive(),confirm:z.literal(true) }).strict().parse(req.body);
      if (!this.config.updateDir) { res.status(409).json({ error:"This deployment has no managed updater. Follow the host installation guide." }); return; }
      const input = setting(this.db,"available_release");
      if (!input) { res.status(409).json({ error:"Check for a signed release first" }); return; }
      const { signed,release } = this.verify(JSON.parse(input));
      if (body.sequence !== release.sequence || !newer(release,undefined,Number(setting(this.db,"installed_release_sequence") ?? 3))) { res.status(409).json({ error:"Release selection is stale" }); return; }
      const platform = `${process.platform}-${process.arch}`;
      if (!release.artifacts.some(a => a.platform === platform)) { res.status(409).json({ error:`No artifact for ${platform}` }); return; }
      const state = this.updaterState();
      if (state && ["installing","checking","recovering"].includes(state.status)) { res.status(409).json({ error:"An update is already running" }); return; }
      const requests = resolve(this.config.updateDir,"requests");
      mkdirSync(requests,{ recursive:true,mode:0o700 });
      audit(this.db,"admin","software.install_approved",{ version:release.version,sequence:release.sequence });
      try { writeFileSync(join(requests,"pending.json"),JSON.stringify(signed),{ flag:"wx",mode:0o600 }); }
      catch (e) { if ((e as NodeJS.ErrnoException).code === "EEXIST") { res.status(409).json({ error:"An update is already queued" }); return; } throw e; }
      res.status(202).json({ ok:true,version:release.version });
    });
    return router;
  }
}
