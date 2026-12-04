import React, { useEffect, useState } from "react";
import { api } from "./api.js";

type Message = {
  seq:number;id:string;peer_id:string;direction:string;source_id:string;destination_id:string;
  text:string;media_type:string|null;created_at:number;remote_stored_at:number|null;
  delivered_at:number|null;opened_at:number|null;outcome:string;expires_at:number;canceled_at:number|null;
};
export function RemoteArchive() {
  const [rows,setRows] = useState<Message[]>([]),[selected,setSelected] = useState<Message|null>(null);
  const [more,setMore] = useState(false),[error,setError] = useState("");
  async function load(after = 0) {
    try {
      const messages = await api<Message[]>(`/admin/federation/messages?after=${after}`);
      setRows(previous => after ? [...previous,...messages] : messages);setMore(messages.length === 100);
    } catch(e) { setError((e as Error).message); }
  }
  useEffect(() => { void load(); },[]);
  return <section className="panel">
    <div className="section-heading"><h2>Cross-household archive</h2><button onClick={() => void load()}>Refresh remote archive</button></div>
    {error && <p role="alert" className="error">{error}</p>}
    {!rows.length ? <p>No cross-household messages yet.</p> : <div className="table-wrap"><table><thead><tr><th>Direction / household</th><th>Message</th><th>Status</th><th /></tr></thead><tbody>{[...rows].reverse().map(m =>
      <tr key={m.seq}><td>{m.direction === "out" ? "Outgoing" : "Incoming"}<small>{m.peer_id}</small></td><td className="preview">{m.text || m.media_type}</td>
        <td><span className="badge">{m.opened_at ? "Opened" : m.delivered_at ? "Delivered" : m.canceled_at ? "Canceled" : m.outcome==="rejected" ? "Rejected" : m.outcome==="failed" ? "Failed" : Date.now()>=m.expires_at || Date.now()-m.created_at>=60000 ? "Delivery unconfirmed" : "Delivering…"}</span>
          {!m.delivered_at && Date.now()>=m.expires_at && <small>Expired; attempts stopped</small>}</td><td><button onClick={() => setSelected(m)}>Review remote message</button>
        {!m.delivered_at && !m.canceled_at && <button onClick={()=>void (async()=>{
          try {
            const result=await api<{cancellation?:string;label?:string}>("/admin/messages/cancel","POST",{id:m.id,sourceId:m.source_id,peerId:m.peer_id,direction:m.direction});
            if(result.cancellation==="unconfirmed")setError("Cancellation unconfirmed. Retry explicitly when the gateway reconnects.");
            await load();
          }catch(e){setError((e as Error).message);}
        })()}>Cancel remote pending delivery</button>}</td></tr>)}</tbody></table></div>}
    {more && <button onClick={() => void load(rows.at(-1)!.seq)}>Load next 100 remote messages</button>}
    {selected && <div className="remote-detail">
      <div className="section-heading"><h3>Remote message review</h3><button onClick={() => setSelected(null)}>Close remote review</button></div>
      <small>{selected.source_id} → {selected.destination_id}</small>
      <p className="message-text">{selected.text}</p>
      <button className="danger" onClick={()=>void (async()=>{
        if(!confirm("Purge this content? Local pending delivery stops, but remote downloaded/accepted copies cannot be recalled."))return;
        try{await api("/admin/storage/purge","POST",{confirm:true,archive:"remote",seq:selected.seq});setSelected(null);await load();}catch(e){setError((e as Error).message);}
      })()}>Purge remote archived content</button>
      {selected.outcome==="rejected" && <p className="notice">Rejected by policy. Original content retained for household review.</p>}
      {selected.media_type?.startsWith("image/") && <img className="attachment" alt="Archived remote attachment" src={`/api/admin/federation/archive/${selected.seq}/media`} />}
      {selected.media_type?.startsWith("audio/") && <audio controls preload="none" src={`/api/admin/federation/archive/${selected.seq}/media`} />}
      {selected.media_type?.startsWith("video/") && <video className="attachment" controls preload="none" src={`/api/admin/federation/archive/${selected.seq}/media`} />}
      <code>{selected.id}</code>
    </div>}
  </section>;
}
