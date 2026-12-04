import React, { useEffect, useState } from "react";
import { api } from "./api.js";
type Status = { freeBytes:number;databaseBytes:number;retentionDays:number };
export function Storage() {
  const [status,setStatus] = useState<Status|null>(null),[error,setError] = useState(""),[busy,setBusy] = useState(false);
  const [download,setDownload] = useState<string|null>(null);
  const load = async () => setStatus(await api<Status>("/admin/storage"));
  useEffect(() => { void load().catch(e => setError(e.message)); },[]);
  async function action(fn:()=>Promise<void>) {
    setBusy(true);setError("");
    try { await fn();await load(); } catch(e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  return <>
    {error && <p role="alert" className="error">{error}</p>}
    <section className="panel"><h2>Storage and recovery</h2>
      <p>Database: {((status?.databaseBytes ?? 0)/1048576).toFixed(1)} MiB · Free disk: {((status?.freeBytes ?? 0)/1073741824).toFixed(1)} GiB</p>
      {!!status && status.freeBytes < 1024*1024*1024 && <p className="notice">Less than 1 GiB available. New messages will be refused if archival writes fail.</p>}
      <p>Export a consistent SQLite snapshot while the gateway runs. It contains the full archive, household private keys, and authentication data. Keep it private and encrypted.</p>
      <button disabled={busy} onClick={() => void action(async () => {
        const backup = await api<{ url:string }>("/admin/storage/backup","POST");setDownload(backup.url);
      })}>Create household backup</button>
      {download && <p><a href={download} download>Download private household backup</a><small>The exported copy also remains on this gateway until removed by the host administrator.</small></p>}
    </section>
    <section className="panel"><h2>Archive retention</h2>
      <p>Zero keeps content forever. A nonzero period enables explicit pruning of old delivered, canceled or expired messages. Pending deliveries are protected. No background deletion occurs. Identifiers, hashes, receipts, and audit metadata remain.</p>
      <form key={status?.retentionDays} onSubmit={e => {
        e.preventDefault();const data = new FormData(e.currentTarget);
        void action(async () => { await api("/admin/storage/retention","PUT",{ days:Number(data.get("days")) }); });
      }}><label>Content retention in days<input type="number" name="days" min={0} max={36500} required defaultValue={status?.retentionDays ?? 0} /></label><button disabled={busy}>Save retention setting</button></form>
      <button className="danger" disabled={busy || !status?.retentionDays} onClick={() => {
        if (confirm("Permanently remove eligible old content and attachments? Take a private backup first. This cannot be undone through the app.")) void action(async () => { await api("/admin/storage/prune","POST",{ confirm:true }); });
      }}>Prune eligible archive content</button>
      <p className="footnote">SQLite reuses freed pages internally; file size may not shrink. Protected backups remain until deliberately removed.</p>
    </section>
  </>;
}
