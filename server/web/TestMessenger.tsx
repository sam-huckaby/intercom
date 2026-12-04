import React,{useState} from "react";
import {TestDeviceClient,uuid} from "./device-client.js";

type Message={id:string;sourceId:string;text:string;delivery:string};
export function TestMessenger() {
  const [client]=useState(()=>new TestDeviceClient());
  const [address,setAddress]=useState(location.origin),[name,setName]=useState("Test device"),[code,setCode]=useState("");
  const [connected,setConnected]=useState(false),[error,setError]=useState(""),[busy,setBusy]=useState(false);
  const [devices,setDevices]=useState<{id:string;name:string;canSend:boolean}[]>([]),[destination,setDestination]=useState("");
  const [text,setText]=useState(""),[messages,setMessages]=useState<Message[]>([]);
  const [outbox,setOutbox]=useState<{id:string;text:string;destination:{deviceId:string}}|null>(null);
  async function perform(action:()=>Promise<void>) {setBusy(true);setError("");try{await action();}catch(e){setError((e as Error).message);}finally{setBusy(false);}}
  async function refresh() {
    const directory=await client.rpc<{devices:typeof devices}>("directory.list");
    setDevices(directory.devices.filter(d=>d.id!==client.deviceId));
    const received:Message[]=[];let cursor:string|null=null;
    do {
      const page:{items:Message[];cursor:string|null;hasMore:boolean}=await client.rpc("inbox.list",cursor ? {cursor} : {});
      for(const message of page.items) {
        const key=`intercom-test:${client.deviceId}:${message.sourceId}:${message.id}`;
        // Storage failure must prevent delivery acknowledgment.
        localStorage.setItem(key,JSON.stringify(message));
        await client.rpc("message.acknowledge",{id:message.id,sourceId:message.sourceId,status:"delivered"});
        received.push(message);
      }
      cursor=page.hasMore ? page.cursor : null;
    }while(cursor);
    setMessages(previous=>[...received,...previous.filter(m=>!received.some(n=>n.id===m.id && n.sourceId===m.sourceId))]);
  }
  return <main className="workspace">
    <h1>LAN test messenger</h1>
    <p>Temporary trusted-LAN tool. No relay messaging, push, or background polling. Closing this page loses its device keys; revoke it and enroll a fresh device.</p>
    <p><a href="/">Household administration</a></p>
    {error && <p role="alert">{error}</p>}
    {!code && <form onSubmit={e=>{e.preventDefault();void perform(async()=>{await client.requestPairing(address,name);setCode(client.code);});}}>
      <label>Test device name<input value={name} onChange={e=>setName(e.target.value)} required /></label>
      <label>Gateway address<input value={address} onChange={e=>setAddress(e.target.value)} placeholder="192.168.1.20:3210" required /></label>
      <button disabled={busy}>Request access</button>
    </form>}
    {code && !connected && <section><h2>Pairing code: {code}</h2><p>In the trusted gateway’s Devices screen, enter this code to approve {name}. Only continue after the administrator accepts the code.</p>
      <button disabled={busy} onClick={()=>void perform(async()=>{await client.connect();setConnected(true);await refresh();})}>Connect after approval</button></section>}
    {connected && <>
      <button disabled={busy} onClick={()=>void perform(async()=>{await client.connect();await refresh();})}>Check for messages</button>
      <form onSubmit={e=>{e.preventDefault();void perform(async()=>{
        const message=outbox ?? {id:uuid(),destination:{deviceId:destination},text};setOutbox(message);
        const result=await client.rpc<{acceptance:string}>("message.send",message);
        if(result.acceptance!=="accepted")throw new Error(result.acceptance==="rejected" ? "Message rejected. Discard this attempt before composing a new message." : "Delivery unconfirmed. Retry this same message explicitly.");
        setOutbox(null);setText("");
      });}}>
        <label>Destination<select aria-label="Destination" value={destination} onChange={e=>setDestination(e.target.value)} disabled={!!outbox} required>
          <option value="">Choose a device</option>{devices.filter(d=>d.canSend).map(d=><option key={d.id} value={d.id}>{d.name}</option>)}
        </select></label>
        <label>Message<textarea value={text} onChange={e=>setText(e.target.value)} disabled={!!outbox} required /></label>
        <button disabled={busy}>{outbox ? "Retry same message" : "Send message"}</button>
        {outbox && <button type="button" onClick={()=>setOutbox(null)}>Discard local attempt</button>}
      </form>
      {messages.map(m=><section className="panel" key={`${m.sourceId}:${m.id}`}><p>{m.text}</p>
        <button disabled={busy} onClick={()=>void perform(async()=>{await client.rpc("message.acknowledge",{id:m.id,sourceId:m.sourceId,status:"opened"});})}>Mark opened</button>
      </section>)}
    </>}
  </main>;
}
