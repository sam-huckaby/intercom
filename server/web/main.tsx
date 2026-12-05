import React, { useEffect, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./style.css";
import { api } from "./api.js";
import { Connections } from "./Connections.js";
import { Software } from "./Software.js";
import { RemoteArchive } from "./RemoteArchive.js";
import { Storage } from "./Storage.js";
import { DevicePairing } from "./DevicePairing.js";
import { TestMessenger } from "./TestMessenger.js";
import { AdminMessenger } from "./AdminMessenger.js";

type Device = {
  id: string; name: string; capabilities: Record<string, boolean>; scope?:string;
  created_at: number; last_seen_at: number | null; revoked_at: number | null;
};
type Message = {
  seq: number; id: string; source_id: string; destination_id: string; text: string;
  media_type: string | null; media_bytes: number | null; created_at: number;
  delivered_at: number | null; opened_at: number | null;expires_at:number;canceled_at:number|null;outcome:string;
};
type Audit = { seq: number; at: number; actor: string; action: string; details: string };
type Permission = { source_id: string; destination_id: string; allowed: number;visible:number };
type Overview = {
  household: string; networkId: string; version: string;
  devices: { total: number }; messages: { total: number; unopened: number; mediaBytes: number };
};
const date = (time: number | null) => time ? new Date(time).toLocaleString() : "Not yet";
const shortId = (id: string) => id.slice(0, 8);

function App() {
  const [mode, setMode] = useState<"loading" | "setup" | "login" | "dashboard">("loading");
  const [tab, setTab] = useState("Overview");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [messages, setMessages] = useState<Message[]>([]);
  const [events, setEvents] = useState<Audit[]>([]);
  const [permissions, setPermissions] = useState<Permission[]>([]);
  const [selected, setSelected] = useState<Message | null>(null);
  const [filter, setFilter] = useState("");
  const [moreMessages, setMoreMessages] = useState(false);
  const [moreEvents, setMoreEvents] = useState(false);
  const name = (id: string) => devices.find(s => s.id === id)?.name ?? (id === "admin" ? "Administrator" : shortId(id));
  const active = devices.filter(s => !s.revoked_at && s.scope!=="admin");

  async function refresh() {
    const [o, s, m, a, p] = await Promise.all([
      api<Overview>("/admin/overview"), api<Device[]>("/admin/devices"),
      api<Message[]>("/admin/messages?limit=100"), api<Audit[]>("/admin/audit?limit=100"),
      api<Permission[]>("/admin/permissions"),
    ]);
    setOverview(o); setDevices(s); setMessages(m); setEvents(a); setPermissions(p);
    setMoreMessages(m.length === 100); setMoreEvents(a.length === 100);
  }
  useEffect(() => {
    void (async () => {
      try {
        const status = await api<{ configured: boolean }>("/status");
        if (!status.configured) { setMode("setup"); return; }
        try { await refresh(); setMode("dashboard"); }
        catch { setMode("login"); }
      } catch (e) { setError((e as Error).message); }
    })();
  }, []);
  async function perform(action: () => Promise<void>) {
    setBusy(true); setError("");
    try { await action(); } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  function authenticate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    void perform(async () => {
      if (mode === "setup") {
        await api("/setup", "POST", { household: data.get("household"), password: data.get("password"), token: data.get("token") });
      } else await api("/admin/login", "POST", { password: data.get("password") });
      await refresh(); setMode("dashboard");
    });
  }
  async function loadMore(kind: "messages" | "audit") {
    if (kind === "messages") {
      const rows = await api<Message[]>(`/admin/messages?limit=100&after=${messages.at(-1)?.seq ?? 0}`);
      setMessages([...messages, ...rows]); setMoreMessages(rows.length === 100);
    } else {
      const rows = await api<Audit[]>(`/admin/audit?limit=100&after=${events.at(-1)?.seq ?? 0}`);
      setEvents([...events, ...rows]); setMoreEvents(rows.length === 100);
    }
  }

  if (mode !== "dashboard") return <main className="welcome">
    <div className="brand"><span className="mark">i</span> intercom<span className="brand-dot">.</span></div>
    <section className="auth-card">
      <span className="eyebrow">YOUR HOUSEHOLD, CONNECTED</span>
      <h1>{mode === "setup" ? "Make yourself at home." : mode === "loading" ? "Connecting to your gateway…" : "Welcome home."}</h1>
      <p className="muted">{mode === "setup" ? "Set up your private gateway. Your household owns its devices, permissions, and message archive." : "Sign in to your household’s control center."}</p>
      {error && <div role="alert" className="error">{error}</div>}
      {mode !== "loading" && <form onSubmit={authenticate}>
        {mode === "setup" && <>
          <label>Household name<input name="household" placeholder="The Huckabys" maxLength={80} required /></label>
          <label>Setup token<input name="token" autoComplete="off" required /><small>Printed in the gateway’s startup terminal.</small></label>
        </>}
        <label>Administrator password<input name="password" type="password" autoComplete={mode === "setup" ? "new-password" : "current-password"} minLength={mode === "setup" ? 12 : 1} maxLength={256} required /></label>
        {mode === "setup" && <small>At least 12 characters. Store this password somewhere safe.</small>}
        <button className="primary wide" disabled={busy}>{busy ? "Please wait…" : mode === "setup" ? "Create household" : "Open control center"}</button>
      </form>}
    </section>
    <p className="auth-footer">Local by design. Owned by your household.</p>
  </main>;

  return <div className="shell">
    <aside className="sidebar">
      <div className="brand"><span className="mark">i</span> intercom<span className="brand-dot">.</span></div>
      <div className="household-label">HOUSEHOLD GATEWAY</div>
      <div className="household-name">{overview?.household}</div>
      <nav aria-label="Control center">{["Overview", "Messages", "Devices", "Permissions", "Connected households", "Message archive", "Activity", "Storage", "Software"].map(t =>
        <button key={t} className={tab === t ? "nav active" : "nav"} onClick={() => { setTab(t); setSelected(null); }}>{t}</button>)}</nav>
      <div className="sidebar-bottom"><span className="status-dot" /> Local network<br /><small>Gateway v{overview?.version}</small></div>
    </aside>
    <main className="workspace">
      <header><div><span className="eyebrow">CONTROL CENTER</span><h1>{tab}</h1></div>
        <div className="header-actions">
          <button disabled={busy} onClick={() => void perform(refresh)}>Refresh</button>
          <button disabled={busy} onClick={() => void perform(async () => { await api("/admin/logout", "POST"); sessionStorage.removeItem("intercom.admin.pending-message"); setMode("login"); setSelected(null); })}>Sign out</button>
        </div>
      </header>
      {error && <div role="alert" className="error">{error}</div>}
      {tab === "Messages" && <AdminMessenger devices={devices} onChanged={refresh} />}
      {tab === "Overview" && <>
        <section className="hero"><div><span className="eyebrow">A LITTLE CLOSER, EVEN FROM ANOTHER ROOM</span><h2>A home for every hello.</h2>
          <p>Your devices share one local gateway.<br />Every accepted message is archived before delivery.</p></div><div className="hero-art" aria-hidden="true">⌂<span>•••</span></div></section>
        <section className="stats">
          <div className="stat"><span>Paired devices</span><strong>{overview?.devices.total}</strong><small>Active household endpoints</small></div>
          <div className="stat"><span>Archived messages</span><strong>{overview?.messages.total}</strong><small>{overview?.messages.unopened} not opened at destination</small></div>
          <div className="stat"><span>Attachment storage</span><strong>{((overview?.messages.mediaBytes ?? 0) / 1048576).toFixed(1)} <em>MiB</em></strong><small>Originals retained for review</small></div>
        </section>
        <section className="panel"><div className="section-heading"><h2>Your household, your rules.</h2><span className="badge">HOUSEHOLD OWNED</span></div>
          <p>Devices connect to this gateway, not to each other. You manage pairing, review the archive, and decide who can send where.</p>
          <div className="actions"><button className="primary" onClick={() => setTab("Devices")}>Manage devices</button><button onClick={() => setTab("Message archive")}>Review messages</button></div>
          <p className="footnote">Connect other households with explicit device permissions. Software installation requires your approval.</p>
        </section>
      </>}
      {tab === "Devices" && <>
        <DevicePairing onChanged={refresh} />
        <div className="device-grid">{devices.map(s => <section className={`panel device ${s.revoked_at ? "revoked" : ""}`} key={s.id}>
          <div className="section-heading"><div className="device-icon">▣</div><span className="badge">{s.revoked_at ? "REVOKED" : s.last_seen_at && Date.now() - s.last_seen_at < 60_000 ? "SEEN RECENTLY" : "PAIRED"}</span></div>
          <h2>{s.name}</h2><code>{shortId(s.id)}</code><p className="muted">Last contact: {date(s.last_seen_at)}</p>
          <div className="chips">{Object.entries(s.capabilities).filter(([, enabled]) => enabled).map(([key]) => <span key={key}>{key.replace(/([A-Z])/g, " $1").toLowerCase()}</span>)}</div>
          {s.scope==="admin" && <p>Gateway messaging identity · change its display name under Messages.</p>}
          {!s.revoked_at && s.scope!=="admin" && <button className="danger" disabled={busy} onClick={() => {
            if (confirm(`Revoke ${s.name}? It will lose access immediately. Archived messages remain.`)) void perform(async () => { await api(`/admin/devices/${s.id}/revoke`, "POST"); await refresh(); });
          }}>Revoke access</button>}
        </section>)}</div>
        {!devices.length && <Empty title="Every room starts somewhere." text="Create an invitation, then approve your first device. Native clients remain deferred; the optional LAN test messenger is available for testing." />}
      </>}
      {tab === "Permissions" && <section className="panel">
        <h2>Who can send where</h2><p className="muted">Local devices can communicate by default. Phones require explicit visibility and sending permission. Changes also apply to pending messages that have not been fetched.</p>
        {active.length < 2 ? <Empty title="Pair two devices to begin." text="Permissions connect a source device to a destination device." /> : <>
          <form className="permission-form" onSubmit={e => {
            e.preventDefault(); const data = new FormData(e.currentTarget);
            void perform(async () => { await api("/admin/permissions", "PUT", { sourceId: data.get("source"), destinationId: data.get("destination"), allowed: data.get("allowed") === "true",visible:data.get("visible")==="true" }); await refresh(); });
          }}>
            <label>From<select name="source">{active.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
            <label>To<select name="destination">{active.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label>
            <label>Rule<select name="allowed"><option value="false">Block sending</option><option value="true">Allow sending</option></select></label>
            <label>Visibility<select name="visible"><option value="true">Visible to source</option><option value="false">Hidden from source</option></select></label>
            <button className="primary" disabled={busy}>Save rule</button>
          </form>
          <div className="table-wrap"><table><thead><tr><th>From</th><th>To</th><th>Sending</th><th>Visibility</th></tr></thead><tbody>{permissions.map(p =>
            <tr key={`${p.source_id}-${p.destination_id}`}><td>{name(p.source_id)}</td><td>{name(p.destination_id)}</td><td><span className={`badge ${p.allowed && p.visible ? "" : "blocked"}`}>{p.allowed && p.visible ? "ALLOWED" : "BLOCKED"}</span></td><td>{p.visible ? "Visible" : "Hidden"}</td></tr>)}</tbody></table></div>
          {!permissions.length && <p className="muted">No overrides. Local devices can send to one another; phones remain hidden until explicitly authorized.</p>}
        </>}
      </section>}
      {tab === "Connected households" && <Connections devices={devices.filter(d=>d.scope!=="admin")} />}
      {tab === "Message archive" && <>
        <p className="muted">Original content retained for household review. Opening a message here does not mark it opened on its destination device.</p>
        <label className="search">Filter loaded messages<input value={filter} onChange={e => setFilter(e.target.value)} placeholder="Device name or message text…" /></label>
        <section className="panel">
          {messages.length ? <div className="table-wrap"><table><thead><tr><th>Route</th><th>Message</th><th>Accepted</th><th>Status</th><th /></tr></thead><tbody>
            {[...messages].reverse().filter(m => `${name(m.source_id)} ${name(m.destination_id)} ${m.text}`.toLowerCase().includes(filter.toLowerCase())).map(m =>
              <tr key={`${m.source_id}:${m.id}`}><td><strong>{name(m.source_id)}</strong><small>→ {name(m.destination_id)}</small></td><td className="preview">{m.text || m.media_type}{m.media_type && <small>{m.media_type}</small>}</td><td>{date(m.created_at)}</td><td><span className="badge">{m.outcome==="rejected" ? "Rejected" : m.opened_at ? "Opened" : m.delivered_at ? "Delivered" : m.canceled_at ? "Canceled" : Date.now()>=m.expires_at || Date.now()-m.created_at>=60000 ? "Delivery unconfirmed" : "Delivering…"}</span>
              {!m.delivered_at && !m.canceled_at && Date.now()>=m.expires_at && <small>Expired; delivery attempts stopped</small>}</td><td><button onClick={() => setSelected(m)}>Review</button>
              {m.outcome==="accepted" && !m.delivered_at && !m.canceled_at && <button onClick={()=>void perform(async()=>{await api("/admin/messages/cancel","POST",{id:m.id,sourceId:m.source_id});await refresh();})}>Cancel pending delivery</button>}</td></tr>)}
          </tbody></table></div> : <Empty title="An archive for every hello." text="Accepted messages will appear here, including their original attachments." />}
          {moreMessages && <button disabled={busy} onClick={() => void perform(() => loadMore("messages"))}>Load next 100 messages</button>}
        </section>
        <RemoteArchive />
        {selected && <section className="panel message-detail" aria-label="Message review">
          <div className="section-heading"><h2>{name(selected.source_id)} → {name(selected.destination_id)}</h2><button onClick={() => setSelected(null)}>Close review</button></div>
          <p className="message-text">{selected.text}</p>
          <button className="danger" disabled={busy} onClick={()=>void perform(async()=>{
            if(!confirm("Purge this archived content? Pending delivery will be canceled. Metadata remains; backups are not erased."))return;
            await api("/admin/storage/purge","POST",{confirm:true,archive:"local",seq:selected.seq});setSelected(null);await refresh();
          })}>Purge archived content</button>
          {selected.media_type?.startsWith("image/") && <img className="attachment" alt="Archived message attachment" src={`/api/admin/messages/${selected.id}/media?sourceId=${selected.source_id}`} />}
          {selected.media_type?.startsWith("audio/") && <audio controls preload="none" src={`/api/admin/messages/${selected.id}/media?sourceId=${selected.source_id}`} />}
          {selected.media_type?.startsWith("video/") && <video className="attachment" controls preload="none" src={`/api/admin/messages/${selected.id}/media?sourceId=${selected.source_id}`} />}
          <dl><dt>Message ID</dt><dd>{selected.id}</dd><dt>Accepted</dt><dd>{date(selected.created_at)}</dd><dt>Delivered</dt><dd>{date(selected.delivered_at)}</dd><dt>Opened at device</dt><dd>{date(selected.opened_at)}</dd></dl>
        </section>}
      </>}
      {tab === "Activity" && <section className="panel"><h2>Gateway activity</h2><p className="muted">Pairing, permission changes, rejected sends, and message receipts. This is an application audit log, not a tamper-proof ledger.</p>
        <div className="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Event</th><th>Details</th></tr></thead><tbody>{[...events].reverse().map(e =>
          <tr key={e.seq}><td>{date(e.at)}</td><td>{name(e.actor)}</td><td>{e.action}</td><td><code className="event-details">{e.details}</code></td></tr>)}</tbody></table></div>
        {moreEvents && <button disabled={busy} onClick={() => void perform(() => loadMore("audit"))}>Load next 100 events</button>}
      </section>}
      {tab === "Software" && <Software version={overview?.version ?? ""} networkId={overview?.networkId ?? ""} />}
      {tab === "Storage" && <Storage />}
      <footer>PRIVATE HOUSEHOLD INTERCOM <span>Messages are reviewable by this household’s administrator.</span></footer>
    </main>
  </div>;
}
function Empty({ title, text }: { title: string; text: string }) {
  return <div className="empty"><span aria-hidden="true">◌</span><h2>{title}</h2><p>{text}</p></div>;
}

createRoot(document.getElementById("root")!).render(location.pathname==="/test-messenger" ? <TestMessenger /> : <App />);
