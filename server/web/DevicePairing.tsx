import React,{useEffect,useState} from "react";
import QRCode from "qrcode";
import {api} from "./api.js";

type Enrollment={id:string;name:string;code:string|null;method:"address"|"invitation";approved_at:number|null;expires_at:number;scope:string};
type Policy={deliveryHours:number;attachmentBytes:number;archiveBytes:number;pendingMessages:number};
export function DevicePairing({onChanged}:{onChanged:()=>Promise<void>}) {
  const [invitation,setInvitation]=useState(""),[qr,setQr]=useState(""),[scope,setScope]=useState("device"),[membershipId,setMembership]=useState("");
  const [memberships,setMemberships]=useState<{id:string;label:string}[]>([]),[pending,setPending]=useState<Enrollment[]>([]);
  const [localDevices,setLocalDevices]=useState<{id:string;name:string;scope:string;revoked_at:number|null}[]>([]);
  const [sharing,setSharing]=useState<Record<string,string[]>>({});
  const [codes,setCodes]=useState<Record<string,string>>({});
  const [policy,setPolicy]=useState<Policy|null>(null),[error,setError]=useState(""),[testEnabled,setTestEnabled]=useState(false);
  async function load() {
    const [e,p,status,f,d]=await Promise.all([api<Enrollment[]>("/admin/devices/enrollments"),api<Policy>("/admin/delivery-policy"),
      api<{testMessenger:boolean}>("/status"),api<{memberships:typeof memberships}>("/admin/federation"),api<typeof localDevices>("/admin/devices")]);
    setPending(e.filter(e=>!e.approved_at));setPolicy(p);setTestEnabled(status.testMessenger);setMemberships(f.memberships);
    setLocalDevices(d.filter(d=>d.scope==="device" && !d.revoked_at));
  }
  async function run(action:()=>Promise<void>) {setError("");try{await action();}catch(e){
    const message=(e as Error).message;
    setError(message==="ENROLLMENT_CONFIRMATION_REJECTED" ? "That code does not match, or the request expired. Check the code on the device."
      : message==="PAIRING_CODE_ATTEMPTS_EXHAUSTED" ? "Too many incorrect codes. Reject this request and start fresh on the device." : message);
  }}
  useEffect(()=>{void run(load);},[]);
  return <section className="panel">
    <h2>Pair a device</h2>
    <p>On your device, enter this gateway’s address and request access. Refresh the requests below, then enter the six-digit code shown on that device to approve it. Requests expire in ten minutes.</p>
    <p>Only approve devices you recognize. Reinstalled or replacement devices start fresh.</p>
    {error && <p role="alert">{error}</p>}
    {testEnabled && <p><a href="/test-messenger" target="_blank" rel="noreferrer">Open LAN test messenger</a></p>}
    <button onClick={()=>void run(load)}>Refresh pending enrollments</button>
    {pending.length===0 && <p>No devices are waiting for approval.</p>}
    {pending.map(e=><section key={e.id}><h3>{e.name}</h3>
      <p>{e.scope==="lan-test" ? "LAN-test browser — local testing only" : e.scope==="phone" ? "Phone gateway" : "Local device"} · Expires {new Date(e.expires_at).toLocaleTimeString()}</p>
      {e.method==="address"
        ? <label>Code shown on {e.name}<input aria-label={`${e.name} pairing code`} inputMode="numeric" autoComplete="off" maxLength={6}
            value={codes[e.id] ?? ""} onChange={event=>setCodes({...codes,[e.id]:event.target.value.replace(/\D/g,"")})} placeholder="6-digit code" /></label>
        : <p>Verification code: <strong>{e.code}</strong></p>}
      {e.scope==="phone" && <fieldset><legend>Local devices this phone may see and exchange messages with</legend>
        <p>No devices selected means no access. Change individual directions later under Permissions.</p>
        {localDevices.map(d=><label key={d.id}><input type="checkbox" checked={(sharing[e.id] ?? []).includes(d.id)} onChange={event=>setSharing({...sharing,[e.id]:event.target.checked
          ? [...(sharing[e.id] ?? []),d.id] : (sharing[e.id] ?? []).filter(id=>id!==d.id)})}/>{d.name}</label>)}
      </fieldset>}
      <button disabled={e.method==="address"&&!/^\d{6}$/.test(codes[e.id] ?? "")} onClick={()=>void run(async()=>{
        if(e.method==="invitation"&&!confirm(`Do both devices show ${e.code}?`))return;
        await api(`/admin/devices/enrollments/${e.id}/approve`,"POST",{code:e.method==="address" ? codes[e.id] : e.code,...(e.scope==="phone" ? {deviceIds:sharing[e.id] ?? []} : {})});await load();await onChanged();
      })}>{e.method==="address" ? `Approve ${e.name}` : `Codes match — approve ${e.name}`}</button>
      <button onClick={()=>void run(async()=>{await api(`/admin/devices/enrollments/${e.id}`,"DELETE",{});await load();})}>Reject {e.name}</button>
    </section>)}
    <details><summary>Phone gateway or invitation-based pairing</summary>
    <p>Use an invitation for relay-enabled phone gateways or devices that support scanning a QR code.</p>
    <label>Device type<select value={scope} onChange={e=>setScope(e.target.value)}>
      <option value="device">Local device</option><option value="phone">Phone gateway</option>
      {testEnabled && <option value="lan-test">LAN-test browser</option>}
    </select></label>
    {scope==="phone" && <label>Relay membership<select value={membershipId} onChange={e=>setMembership(e.target.value)}><option value="">Choose a group</option>
      {memberships.map(m=><option key={m.id} value={m.id}>{m.label}</option>)}</select></label>}
    <button onClick={()=>void run(async()=>{
      const invitation=await api<Record<string,unknown>>("/admin/devices/invitations","POST",{scope,...(scope==="phone" ? {membershipId} : {})});
      const serialized=JSON.stringify(invitation);setInvitation(serialized);
      // Phone bootstrap QR excludes the large signed grant; it is retrieved separately.
      const {relay,...bootstrap}=invitation;
      const r=relay as Record<string,unknown>|undefined;
      setQr(await QRCode.toDataURL(JSON.stringify({...bootstrap,...(r ? {relay:{url:r.url,membershipId:r.membershipId,gatewayId:(r.gatewayCard as {id:string}).id,gatewayFingerprint:r.gatewayFingerprint}} : {})}),{width:320}));
    })}>Create invitation</button>
    {invitation && <><h3>Ready to pair</h3><textarea aria-label="Pairing invitation" readOnly value={invitation}/>{qr && <img src={qr} alt="Pairing invitation QR code"/>}</>}
    </details>
    {policy && <form onSubmit={e=>{e.preventDefault();void run(async()=>{await api("/admin/delivery-policy","PUT",policy);});}}>
      <h2>Delivery and storage limits</h2>
      <label>Pending delivery hours (minimum 24)<input type="number" min={24} max={8760} value={policy.deliveryHours} onChange={e=>setPolicy({...policy,deliveryHours:Number(e.target.value)})}/></label>
      <label>Attachment limit in bytes (maximum 8388608)<input type="number" min={0} max={8388608} value={policy.attachmentBytes} onChange={e=>setPolicy({...policy,attachmentBytes:Number(e.target.value)})}/></label>
      <label>Archive content limit in bytes<input type="number" min={1024} value={policy.archiveBytes} onChange={e=>setPolicy({...policy,archiveBytes:Number(e.target.value)})}/></label>
      <label>Pending message limit<input type="number" min={1} max={100000} value={policy.pendingMessages} onChange={e=>setPolicy({...policy,pendingMessages:Number(e.target.value)})}/></label>
      <button>Save delivery policy</button>
    </form>}
  </section>;
}
