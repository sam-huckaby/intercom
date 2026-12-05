import React,{useEffect,useState} from "react";
import {api} from "./api.js";
import {uuid} from "./device-client.js";

type Device={id:string;name:string;revoked_at:number|null;scope?:string};
type Message={seq:number;id:string;source_id:string;destination_id:string;text:string;created_at:number;
  delivered_at:number|null;opened_at:number|null;expires_at:number;canceled_at:number|null;purged_at:number|null;outcome:string};
type Profile={id:string|null;name:string};
type Pending={id:string;destinationId:string;text:string};
const pendingKey="intercom.admin.pending-message";

export function AdminMessenger({devices,onChanged}:{devices:Device[];onChanged:()=>Promise<void>}) {
  const [profile,setProfile]=useState<Profile>({id:null,name:"Admin"}),[name,setName]=useState("");
  const [messages,setMessages]=useState<Message[]>([]),[recipient,setRecipient]=useState(""),[draft,setDraft]=useState("");
  const [pending,setPending]=useState<Pending|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState("");
  const [ready,setReady]=useState(false);
  async function load() {
    const p=await api<Profile>("/admin/messaging/profile");
    const rows:Message[]=[];
    for(;;) {
      const page=await api<Message[]>(`/admin/messaging/messages?after=${rows.at(-1)?.seq ?? 0}&limit=100`);
      rows.push(...page);
      if(page.length<100)break;
    }
    setProfile(p);setMessages(rows);
    return {profile:p,messages:rows};
  }
  useEffect(()=>{
    let disposed=false;
    void load().then(({profile})=>{if(!disposed){setName(profile.name);setReady(true);}}).catch(e=>{if(!disposed)setError((e as Error).message);});
    try {
      const raw=sessionStorage.getItem(pendingKey);
      if(raw) {
        const saved=JSON.parse(raw) as Pending;
        if(typeof saved.id!=="string" || typeof saved.destinationId!=="string" || typeof saved.text!=="string")throw new Error("Invalid pending message");
        setPending(saved);setDraft(saved.text);setRecipient(saved.destinationId);
      }
    }catch{setError("Unable to restore the pending message. Do not resend until you have checked the message archive.");}
    // Read-only refresh while the messaging screen is visible. No automatic
    // sends/retries or read receipts when a conversation merely refreshes.
    const timer=setInterval(()=>{if(document.visibilityState==="visible")void load().catch(e=>setError((e as Error).message));},5000);
    return ()=>{disposed=true;clearInterval(timer);};
  },[]);
  async function run(action:()=>Promise<void>) {
    if(busy)return;
    setBusy(true);setError("");
    try{await action();}catch(e){setError((e as Error).message);}finally{setBusy(false);}
  }
  async function openConversation(id:string) {
    setRecipient(id);
    const current=await load();
    for(const m of current.messages.filter(m=>m.destination_id===current.profile.id && m.source_id===id &&
      !m.opened_at && !m.canceled_at && !m.purged_at && m.outcome==="accepted" && (m.delivered_at || m.expires_at>Date.now()))) {
      await api("/admin/messaging/acknowledge","POST",{id:m.id,sourceId:m.source_id});
    }
    await load();
  }
  async function send() {
    const packet=pending ?? {id:uuid(),destinationId:recipient,text:draft};
    // Commit the exact retry packet before the request. Survives navigation
    // and reload in this tab; do not turn an uncertain send into a new ID.
    sessionStorage.setItem(pendingKey,JSON.stringify(packet));
    setPending(packet);
    await api("/admin/messaging/send","POST",packet);
    sessionStorage.removeItem(pendingKey);
    setPending(null);setDraft("");
    await load();await onChanged();
  }
  const targets=devices.filter(d=>d.scope!=="admin");
  const selected=targets.find(d=>d.id===recipient);
  const conversation=messages.filter(m=>m.source_id===recipient || m.destination_id===recipient);
  const status=(m:Message)=>m.outcome==="rejected" ? "Rejected" : m.opened_at ? "Opened" : m.delivered_at ? "Delivered"
    : m.canceled_at ? "Canceled" : m.expires_at<=Date.now() ? "Expired" : "Delivery pending";
  return <>
    <section className="panel">
      <h2>Your gateway’s screen name</h2>
      <p>Devices see this name in their conversations. Renaming keeps the same identity and history. Everyone signed in as administrator shares this inbox.</p>
      <form onSubmit={e=>{e.preventDefault();void run(async()=>{
        const p=await api<Profile>("/admin/messaging/profile","PUT",{name});setProfile(p);setName(p.name);await onChanged();
      });}}>
        <label>Display name<input value={name} maxLength={80} required disabled={!ready || busy} onChange={e=>setName(e.target.value)} placeholder="Mom & Dad"/></label>
        <button disabled={!ready || busy || !name.trim()}>Save display name</button>
      </form>
    </section>
    {error && <p role="alert" className="error">{error}</p>}
    <section className="panel">
      <h2>Conversations</h2>
      <p>Send text to any active device in this gateway—even if it is currently offline. Replies appear here. This identity is not shared with other households.</p>
      <label>Device<select aria-label="Message recipient" value={recipient} disabled={!ready || busy || !!pending}
        onChange={e=>void run(()=>openConversation(e.target.value))}>
        <option value="">Choose a device</option>
        {targets.filter(d=>!d.revoked_at || messages.some(m=>m.source_id===d.id || m.destination_id===d.id)).map(d=>
          <option key={d.id} value={d.id}>{d.name}{d.revoked_at ? " (revoked)" : ""}</option>)}
      </select></label>
      {selected && <>
        <div className="section-heading"><h3>{selected.name}</h3>
          <button disabled={busy} onClick={()=>void run(()=>openConversation(recipient))}>Refresh conversation / mark read</button></div>
        <div aria-label="Conversation messages">
          {conversation.map(m=><article key={m.seq} className="panel">
            <strong>{m.source_id===profile.id ? profile.name : selected.name}</strong>
            <p className="message-text">{m.purged_at ? "Content removed" : m.text}</p>
            <small>{new Date(m.created_at).toLocaleString()} · {status(m)}</small>
          </article>)}
          {!conversation.length && <p>No messages yet.</p>}
        </div>
        <form onSubmit={e=>{e.preventDefault();if(draft.trim() && !selected.revoked_at)void run(send);}}>
          <label>Message<textarea aria-label="Message" value={draft} maxLength={16000} disabled={busy || !!pending || !!selected.revoked_at}
            onChange={e=>setDraft(e.target.value)} onKeyDown={e=>{
              if(e.key==="Enter" && !e.shiftKey && !e.nativeEvent.isComposing){e.preventDefault();e.currentTarget.form?.requestSubmit();}
            }}/></label>
          <button className="primary" disabled={busy || !!selected.revoked_at || !draft.trim()}>{pending ? "Retry same message" : "Send message"}</button>
          {pending && <p>Delivery is unconfirmed. Retry reuses the same message ID to prevent duplicates. Keep this screen open until resolved.</p>}
          {selected.revoked_at && <p>This device is revoked. History remains, but sending is disabled.</p>}
        </form>
      </>}
    </section>
  </>;
}
