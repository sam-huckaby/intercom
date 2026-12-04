import React,{ useEffect,useState } from "react";
import { api } from "./api.js";
type Route={ local_id:string;remote_id:string;send_allowed:number;receive_allowed:number };
type Peer={ id:string;name:string;approved:boolean;fingerprint:string;devices:{ id:string;name:string }[];sharedDeviceIds:string[];routes:Route[];remoteRoutes:Route[] };
type Membership={ id:string;origin:string;label:string;alias:string;publicId:string;online:boolean;enabled:boolean;fingerprint:string;peers:Peer[] };
type Device={ id:string;name:string;revoked_at:number|null };
export function Connections({ devices }:{ devices:Device[] }) {
  const [memberships,setMemberships]=useState<Membership[]>([]),[selected,setSelected]=useState("");
  const [code,setCode]=useState(""),[reply,setReply]=useState("");
  const [error,setError]=useState(""),[busy,setBusy]=useState(false);
  const load=async () => {
    const s=await api<{ memberships:Membership[] }>("/admin/federation");setMemberships(s.memberships);
    setSelected(current => current || s.memberships[0]?.id || "");
  };
  useEffect(() => { void load().catch(e => setError(e.message)); },[]);
  async function perform(fn:()=>Promise<void>) {
    setBusy(true);setError("");
    try { await fn();await load(); } catch(e) { setError((e as Error).message); } finally { setBusy(false); }
  }
  const active=memberships.find(m => m.id===selected);
  const name=(id:string) => devices.find(s => s.id===id)?.name ?? id;
  return <>
    {error && <p role="alert" className="error">{error}</p>}
    <section className="panel"><h2>Friend-group memberships</h2>
      <p>Each Worker is an independent group. Identities, device aliases and permissions are separate. No group directory or messages are bridged automatically.</p>
      {!memberships.length && <p className="notice">Local-only mode. All messaging stays within this gateway until you add a Worker membership.</p>}
      {memberships.map(m => <div className="section-heading" key={m.id}><div><strong>{m.label}</strong><small>{m.origin} · {m.online ? "Live" : "Offline"} · {m.alias}</small></div><button disabled={busy} onClick={() => { setSelected(m.id);setCode("");setReply(""); }}>Manage group</button></div>)}
      <h3>Enroll in another group</h3>
      <form onSubmit={e => {
        e.preventDefault();const f=e.currentTarget,d=new FormData(f);
        void perform(async () => { await api("/admin/federation/memberships","POST",Object.fromEntries(d));f.reset(); });
      }}>
        <label>Worker HTTPS origin<input type="url" name="origin" required /></label>
        <label>Private group label<input name="label" maxLength={80} required /></label>
        <label>Published household name<input name="name" maxLength={80} required /></label>
        <label>Household alias in this group<input name="alias" pattern="[a-z0-9][a-z0-9-]{2,39}" required /></label>
        <label>Enrollment code<input name="enrollmentCode" type="password" autoComplete="off" minLength={16} required /></label>
        <button className="primary" disabled={busy}>Enroll gateway</button>
      </form>
    </section>
    {active && <>
      <section className="panel"><h2>{active.label}</h2><p>{active.origin} · {active.online ? "Connected" : "Unavailable"}</p>
        <div className="actions"><button disabled={busy} onClick={() => void perform(async () => {
          if (!active.enabled) await api(`/admin/federation/memberships/${active.id}/connect`,"POST");
          await api("/admin/federation/sync","POST",{ membershipId:active.id });
        })}>Connect and refresh policies</button><button disabled={busy} onClick={() => void perform(async () => { await api(`/admin/federation/memberships/${active.id}/disable`,"POST"); })}>Disable group connection</button></div>
        <small>Your group-specific fingerprint</small><code className="token">{active.fingerprint}</code>
        <div className="notice">Messages are handed off live, never queued in Cloudflare. Offline gateways fail immediately; an acknowledgement timeout means delivery is unconfirmed. Retry is always explicit.</div>
      </section>
      <section className="panel"><h2>Connect a household</h2>
        <p>Exchange invitation and response codes privately within this group, then compare fingerprints independently.</p>
        <button disabled={busy} onClick={() => void perform(async () => { const r=await api<{ code:string }>("/admin/federation/invitations","POST",{ membershipId:active.id });setCode(r.code); })}>Create household invitation</button>
        {code && <><label htmlFor="household-invitation-code">Invitation code</label><textarea id="household-invitation-code" readOnly value={code} rows={5} /></>}
        <form onSubmit={e => {
          e.preventDefault();const f=e.currentTarget,d=new FormData(f);
          void perform(async () => { const r=await api<{ response?:string }>("/admin/federation/accept","POST",{ membershipId:active.id,code:d.get("code") });setReply(r.response ?? "Connection confirmed.");f.reset(); });
        }}><label>Invitation or response code<textarea name="code" maxLength={18000} required rows={4} /></label><button disabled={busy}>Accept connection code</button></form>
        {reply && <><label htmlFor="response-code">Connection response</label><textarea id="response-code" readOnly rows={5} value={reply} /></>}
      </section>
      {active.peers.map(p => <section className="panel" key={p.id}><div className="section-heading"><h2>{p.name}</h2><span className="badge">{p.approved ? "APPROVED" : "REVOKED"}</span></div><code className="token">{p.fingerprint}</code>
        {p.approved && <>
          <form key={p.sharedDeviceIds.join(",")} onSubmit={e => {
            e.preventDefault();const d=new FormData(e.currentTarget);
            void perform(async () => { await api("/admin/federation/sharing","PUT",{ peerId:p.id,deviceIds:d.getAll("device") }); });
          }}><h3>Shared devices</h3><div className="checks">{devices.filter(s => !s.revoked_at).map(s => <label key={s.id}><input type="checkbox" name="device" value={s.id} defaultChecked={p.sharedDeviceIds.includes(s.id)} />{s.name}</label>)}</div><button disabled={busy}>Save shared devices</button></form>
          <p className="muted">Use “Connect and refresh policies” on both gateways after sharing or changing permissions.</p>
          {!!p.devices.length && !!p.sharedDeviceIds.length && <form className="permission-form" onSubmit={e => {
            e.preventDefault();const d=new FormData(e.currentTarget);
            void perform(async () => { await api("/admin/federation/routes","PUT",{ peerId:p.id,localId:d.get("local"),remoteId:d.get("remote"),send:d.get("send")==="on",receive:d.get("receive")==="on" }); });
          }}><label>Your device<select name="local">{p.sharedDeviceIds.map(id => <option key={id} value={id}>{name(id)}</option>)}</select></label><label>Their device<select name="remote">{p.devices.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}</select></label><div className="checks"><label><input type="checkbox" name="send" />Send</label><label><input type="checkbox" name="receive" />Receive</label></div><button disabled={busy}>Save external rule</button></form>}
          <div className="table-wrap"><table><thead><tr><th>Your device</th><th>Their device</th><th>Your send / receive</th></tr></thead><tbody>{p.routes.map(r => <tr key={`${r.local_id}-${r.remote_id}`}><td>{name(r.local_id)}</td><td>{p.devices.find(s => s.id===r.remote_id)?.name ?? r.remote_id}</td><td>{r.send_allowed ? "yes" : "no"} / {r.receive_allowed ? "yes" : "no"}</td></tr>)}</tbody></table></div>
          <button className="danger" disabled={busy} onClick={() => { if (confirm("Revoke this household connection?")) void perform(async () => { await api(`/admin/federation/peers/${p.id}/revoke`,"POST"); }); }}>Revoke household connection</button>
        </>}
      </section>)}
    </>}
  </>;
}
