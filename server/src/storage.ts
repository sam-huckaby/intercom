import { Router } from "express";
import { backup } from "node:sqlite";
import { statfs, mkdir,chmod } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import { audit, setting, setSetting, transaction, type DB } from "./database.js";

export function storageRouter(db:DB,exportDir:string) {
  const router = Router();
  router.get("/",async (_req,res) => {
    await mkdir(exportDir,{ recursive:true,mode:0o700 });
    const fs = await statfs(exportDir);
    res.json({
      freeBytes:Number(fs.bavail)*Number(fs.bsize),
      databaseBytes:Number(db.prepare("PRAGMA page_count").get()!.page_count)*Number(db.prepare("PRAGMA page_size").get()!.page_size),
      retentionDays:Number(setting(db,"retention_days") ?? 0),
    });
  });
  router.post("/backup",async (_req,res) => {
    await mkdir(exportDir,{ recursive:true,mode:0o700 });
    const id = randomUUID(),filename = join(exportDir,`${id}.sqlite`);
    audit(db,"admin","archive.backup_requested",{ backupId:id });
    await backup(db,filename);
    await chmod(filename,0o600);
    res.status(201).json({ id,url:`/api/admin/storage/backups/${id}` });
  });
  router.get("/backups/:id",(req,res) => {
    const id = z.uuid().parse(req.params.id);
    res.download(join(exportDir,`${id}.sqlite`),`intercom-backup-${id}.sqlite`);
  });
  router.put("/retention",(req,res) => {
    const { days } = z.object({ days:z.number().int().min(0).max(36500) }).strict().parse(req.body);
    transaction(db,() => {
      setSetting(db,"retention_days",String(days));audit(db,"admin","archive.retention_changed",{ days });
    });
    res.json({ ok:true });
  });
  router.post("/prune",(req,res) => {
    z.object({ confirm:z.literal(true) }).strict().parse(req.body);
    const days = Number(setting(db,"retention_days") ?? 0);
    if (!days) { res.status(409).json({ error:"Set a retention period before pruning. Zero means keep forever." }); return; }
    const cutoff = Date.now()-days*24*60*60_000;
    const result = transaction(db,() => {
      // Preserve delivery history and message-ID tombstones; prune content only.
      const local = db.prepare(`UPDATE messages SET text='',media=NULL,purged_at=?
        WHERE created_at<? AND (delivered_at IS NOT NULL OR canceled_at IS NOT NULL OR expires_at<=?) AND purged_at IS NULL`).run(Date.now(),cutoff,Date.now());
      const live=db.prepare(`UPDATE network_messages SET text='',media=NULL,purged_at=?
        WHERE created_at<? AND (delivered_at IS NOT NULL OR canceled_at IS NOT NULL OR expires_at<=?) AND purged_at IS NULL`).run(Date.now(),cutoff,Date.now());
      const counts = { local:Number(local.changes),remote:Number(live.changes) };
      audit(db,"admin","archive.content_pruned",{ days,...counts });return counts;
    });
    db.exec("PRAGMA wal_checkpoint(PASSIVE)");
    res.json(result);
  });
  router.post("/purge",(req,res)=>{
    const b=z.object({confirm:z.literal(true),archive:z.enum(["local","remote"]),seq:z.number().int().positive()}).strict().parse(req.body);
    const table=b.archive==="local" ? "messages" : "network_messages";
    transaction(db,()=>{
      db.prepare(`UPDATE ${table} SET text='',media=NULL,purged_at=?,canceled_at=CASE WHEN delivered_at IS NULL ${table==="network_messages" ? "AND direction='in'" : ""} THEN coalesce(canceled_at,?) ELSE canceled_at END WHERE seq=? AND purged_at IS NULL`).run(Date.now(),Date.now(),b.seq);
      audit(db,"admin","archive.content_purged",b);
    });res.json({ok:true});
  });
  return router;
}
