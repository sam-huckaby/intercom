import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { canonical } from "../src/wire.js";

const bytes=(s:string)=>new TextEncoder().encode(s);
const b64=(b:Uint8Array)=>btoa(String.fromCharCode(...b)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const unb64=(s:string)=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
const random=()=>crypto.getRandomValues(new Uint8Array(32));
export function uuid() {
  const b=crypto.getRandomValues(new Uint8Array(16));b[6]=(b[6]&15)|64;b[8]=(b[8]&63)|128;
  const h=Array.from(b,n=>n.toString(16).padStart(2,"0")).join("");
  return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;
}
const prefix=Uint8Array.from([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]);
export class TestDeviceClient {
  private secret=random();
  private gatewayKey="";
  private sessionId="";
  private sequence=0;
  private received=0;
  private expiresAt=0;
  deviceId="";
  enrollmentId="";
  code="";
  private publicKey() {return b64(new Uint8Array([...prefix,...ed25519.getPublicKey(this.secret)]));}
  private sign(context:string,body:unknown) {return b64(ed25519.sign(bytes(canonical([context,body])),this.secret));}
  private verify(context:string,value:Record<string,unknown>) {
    const {signature,...body}=value,key=unb64(this.gatewayKey);
    if(key.length!==44 || !prefix.every((v,i)=>key[i]===v) ||
      typeof signature!=="string" || !ed25519.verify(unb64(signature),bytes(canonical([context,body])),key.slice(12))) throw new Error("Gateway signature rejected");
    return body;
  }
  private async post(path:string,body:unknown) {
    const r=await fetch("/api/v4/"+path,{method:"POST",headers:{"Content-Type":"application/json","X-Intercom-Request":"4"},body:JSON.stringify(body)});
    const b=await r.json();if(!r.ok) throw new Error(b.error ?? "Request failed");return b;
  }
  private pairing?:{body:Record<string,unknown>;clientNonce:string;offer?:Record<string,unknown>};
  async requestPairing(address:string,name:string) {
    const text=address.trim(),url=new URL(text.includes("://") ? text : `${location.protocol}//${text}`);
    if(!url.port && url.protocol==="http:")url.port="3210";
    if(url.origin!==location.origin || url.username || url.password || url.search || url.hash || !["","/"].includes(url.pathname))
      throw new Error("Open /test-messenger at that gateway address first; browser tests stay on the same gateway.");
    const hash=(value:unknown)=>Array.from(sha256(bytes(canonical(value))),n=>n.toString(16).padStart(2,"0")).join("");
    if(!this.pairing){
      const clientNonce=b64(random());
      this.pairing={clientNonce,body:{protocol:4,requestId:uuid(),name:name.trim(),publicKey:this.publicKey(),scope:"lan-test",
        commitment:hash(["intercom-v4/pairing-commitment",clientNonce]),
        capabilities:{composeText:true,captureAudio:false,captureImage:false,captureVideo:false,displayText:true,displayImages:true,playAudio:true,playVideo:true}}};
    }
    if(this.pairing.body.name!==name.trim())throw new Error("Retry with the original device name, or reload to start fresh.");
    const {body,clientNonce}=this.pairing;
    const signed=await this.post("pairing/request",{...body,signature:this.sign("intercom-v4/pairing-request",body)});
    if(this.pairing.offer && canonical(signed)!==canonical(this.pairing.offer))throw new Error("Pairing offer changed; do not approve this request.");
    if(typeof signed.gatewayPublicKey!=="string")throw new Error("Missing gateway identity");
    this.gatewayKey=signed.gatewayPublicKey; // Provisional until trusted human code verification.
    const offer=this.verify("intercom-v4/pairing-offer",signed);
    if(Object.keys(offer).sort().join(",")!==["protocol","pairingId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt"].sort().join(","))throw new Error("Unexpected pairing offer fields");
    if(offer.protocol!==4 || canonical(offer.request)!==canonical(body) || Number(offer.expiresAt)<=Date.now() ||
      Number(offer.expiresAt)>Date.now()+600000 || unb64(offer.serverNonce as string).length!==32)throw new Error("Pairing offer mismatch");
    this.pairing.offer=signed;
    const proof={pairingId:offer.pairingId,offerHash:hash(signed),clientNonce};
    const answer=this.verify("intercom-v4/pairing-answer",await this.post("pairing/confirm",{...proof,signature:this.sign("intercom-v4/pairing-confirm",proof)}));
    if(Object.keys(answer).sort().join(",")!==["protocol","enrollmentId","gatewayId","gatewayPublicKey","offer","clientNonce","expiresAt","code"].sort().join(","))throw new Error("Unexpected pairing answer fields");
    const {code,...transcript}=answer;
    const calculated=String(Number.parseInt(hash(transcript).slice(0,12),16)%1000000).padStart(6,"0");
    if(answer.enrollmentId!==offer.pairingId || canonical(answer.offer)!==canonical(signed) || answer.clientNonce!==clientNonce || answer.gatewayPublicKey!==this.gatewayKey ||
      answer.gatewayId!==offer.gatewayId || answer.protocol!==4 || answer.expiresAt!==offer.expiresAt ||
      Number(answer.expiresAt)<=Date.now() || code!==calculated)throw new Error("Pairing code transcript mismatch");
    this.enrollmentId=answer.enrollmentId as string;this.code=calculated;
  }
  async connect() {
    if(!this.deviceId) {
      const b={enrollmentId:this.enrollmentId,challenge:b64(random())};
      const status=this.verify("intercom-v4/enrollment-status-answer",await this.post("enrollment-status",{...b,signature:this.sign("intercom-v4/enrollment-status",b)}));
      if(status.challenge!==b.challenge || status.enrollmentId!==this.enrollmentId || !status.approved) throw new Error("Waiting for administrator approval");
      this.deviceId=status.deviceId as string;
    }
    const challenge=b64(random());
    const transcript=this.verify("intercom-v4/handshake-answer",await this.post("session/challenge",{deviceId:this.deviceId,challenge}));
    if(transcript.clientChallenge!==challenge || transcript.deviceId!==this.deviceId || Number(transcript.expiresAt)<=Date.now()) throw new Error("Handshake transcript mismatch");
    const ready=this.verify("intercom-v4/session-ready",await this.post("session/confirm",{sessionId:transcript.sessionId,signature:this.sign("intercom-v4/handshake-confirm",transcript)}));
    if(ready.sessionId!==transcript.sessionId) throw new Error("Session mismatch");
    this.sessionId=ready.sessionId as string;this.expiresAt=Number(ready.expiresAt);this.sequence=0;this.received=0;
  }
  async rpc<T=unknown>(operation:string,body:Record<string,unknown>={}):Promise<T> {
    if(Date.now()>=this.expiresAt-1000)await this.connect();
    const unsigned={protocol:4,sessionId:this.sessionId,sequence:++this.sequence,requestId:uuid(),operation,body};
    const result=this.verify("intercom-v4/response",await this.post("rpc",{...unsigned,signature:this.sign("intercom-v4/request",unsigned)}));
    if(result.requestId!==unsigned.requestId || result.sessionId!==this.sessionId || Number(result.sequence)<=this.received) throw new Error("Response replay or mismatch");
    this.received=Number(result.sequence);
    if(!result.ok) throw new Error((result.error as {code:string}).code);
    return result.result as T;
  }
}
