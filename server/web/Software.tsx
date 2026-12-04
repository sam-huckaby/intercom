import React, { useEffect, useState } from "react";
import { api } from "./api.js";

type Status = {
  configured:boolean;installationEnabled:boolean;pending:boolean;
  available:{ version:string;sequence:number;changelog:string;artifacts:{ platform:string }[] }|null;
  updater:{ status:string;message?:string;version?:string }|null;
};
export function Software({ version,networkId }:{ version:string;networkId:string }) {
  const [status,setStatus] = useState<Status|null>(null);
  const [error,setError] = useState(""),[busy,setBusy] = useState(false);
  const load = async () => {
    try { setStatus(await api<Status>("/admin/updates")); } catch(e) { setError((e as Error).message); }
  };
  useEffect(() => { void load(); },[]);
  async function action(fn:()=>Promise<unknown>) {
    setBusy(true);setError("");
    try { await fn();await load(); } catch(e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  return <>
    {error && <div role="alert" className="error">{error}</div>}
    <section className="panel">
      <div className="section-heading"><h2>Gateway software</h2><span className="badge">v{version}</span></div>
      <p>You choose when to update. Releases are verified against a publisher key installed on this host. Nothing from the relay can initiate an installation.</p>
      <div className="actions">
        <button disabled={busy || !status?.configured} onClick={() => void action(() => api("/admin/updates/check","POST"))}>Check for updates</button>
        <button disabled={busy} onClick={() => void load()}>Refresh update status</button>
      </div>
      {!status?.configured && <p className="notice">Configure the release feed and trusted public key on this host to discover signed updates. Managed installation also requires the update supervisor; see the deployment guide.</p>}
      {status?.updater && <p><strong>{status.updater.status}</strong> {status.updater.message}</p>}
      {status?.pending && <p className="notice">An administrator-approved update is queued. The gateway may briefly disconnect during installation.</p>}
      {status?.available && <section className="release-notes">
        <h3>Available: {status.available.version}</h3>
        <p className="message-text">{status.available.changelog}</p>
        <small>Platforms: {status.available.artifacts.map(a => a.platform).join(", ")}</small>
        <button className="primary" disabled={busy || !status.installationEnabled || status.pending} onClick={() => {
          if (confirm(`Install ${status.available!.version}? The gateway will briefly stop messaging. A recovery backup will be taken.`)) void action(() => api("/admin/updates/install","POST",{ sequence:status.available!.sequence,confirm:true }));
        }}>Install this release</button>
      </section>}
      <h3>0.3.0 · Private live switchboard</h3>
      <ul><li>Isolated Worker memberships and per-group identities.</li><li>Live-only cloud routing; household gateways retain pending deliveries.</li><li>Hybrid post-quantum relay sessions and dual-signed updates.</li><li>Administrator-approved device enrollment, signed LAN sessions, and fresh identities for replacements.</li></ul>
      <div className="notice">Local devices use their household gateway. Native phone gateways can roam through approved relay connections and retrieve messages when opened. No push service is required.</div>
    </section>
    <section className="panel"><h2>Your household identity</h2><p className="muted">Keep this identity and your database when moving to another server.</p><code>{networkId}</code></section>
  </>;
}
