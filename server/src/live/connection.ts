import WebSocket from "ws";
import { signDual,type Identity } from "./crypto.js";
import { SecureEndpoint } from "./session.js";
import {canonical,strictJson} from "../wire.js";
export async function boundedBody(response:Response,max:number) {
  const parts:Uint8Array[]=[];let size=0;
  if (response.body) {
    const reader=response.body.getReader();
    try {
      for (;;) { const r=await reader.read();if (r.done) break;size+=r.value.length;if (size>max) throw new Error("Response too large");parts.push(r.value); }
    } catch(e) { await reader.cancel();throw e; }
  }
  return Buffer.concat(parts).toString();
}
export async function post(origin:string,path:string,input:unknown) {
  const response=await fetch(new URL(path,origin),{
    method:"POST",headers:{ "Content-Type":"application/json","X-Intercom-Request":"4" },body:JSON.stringify(input),
    redirect:"error",signal:AbortSignal.timeout(10000),
  });
  const result=strictJson(await boundedBody(response,32000)) as Record<string,any>;
  if (!response.ok) throw new Error(result.error ?? `Worker request failed (${response.status})`);
  return result;
}
export class LiveConnection {
  private socket?:WebSocket;
  private heartbeat?:NodeJS.Timeout;
  private reconnect?:NodeJS.Timeout;
  private stopped=true;
  private backoff=1000;
  private opening?:Promise<void>;
  constructor(
    readonly origin:string,private identity:Identity,readonly endpoint:SecureEndpoint,
  ) {}
  get online() { return this.socket?.readyState===WebSocket.OPEN; }
  emit(target:string,frame:unknown) {
    if (!this.online || !this.socket) throw new Error("Your group connection is unavailable; not handed off");
    if (this.socket.bufferedAmount>2*1024*1024) throw new Error("Connection backpressure limit reached");
    this.socket.send(JSON.stringify({ type:"route",target,frame }));
  }
  async enroll(alias:string,enrollmentCode:string) {
    const time=Date.now(),nonce=crypto.randomUUID(),card=this.identity.card;
    return post(this.origin,"/v4/enroll",{
      card,alias,time,nonce,enrollmentCode,
      signature:await signDual(this.identity,canonical(["intercom-enroll-v4",this.origin,card,alias,time,nonce])),
    });
  }
  connect() {
    if (this.online) return Promise.resolve();
    if (this.opening) return this.opening;
    this.stopped=false;
    this.opening=this.open().catch(error => { if (!this.stopped) this.scheduleReconnect();throw error; }).finally(() => { this.opening=undefined; });
    return this.opening;
  }
  private async open() {
    const time=Date.now(),nonce=crypto.randomUUID(),id=this.identity.card.id;
    const response=await post(this.origin,"/v4/gateway/ticket",{
      id,time,nonce,signature:await signDual(this.identity,canonical(["intercom-connect-v4",this.origin,id,time,nonce])),
    });
    if (this.stopped) return;
    const url=new URL("/v4/socket",this.origin);url.protocol=url.protocol==="https:" ? "wss:" : "ws:";
    const socket=new WebSocket(url,["intercom-v4",`ticket.${response.ticket}`],{ maxPayload:96000,handshakeTimeout:10000,followRedirects:false });
    this.socket=socket;
    await new Promise<void>((resolve,reject) => {
      socket.once("open",() => { this.backoff=1000;resolve(); });
      socket.once("error",reject);
    });
    socket.on("error",() => {});
    socket.on("message",raw => {
      try {
        const packet=strictJson(raw.toString()) as Record<string,unknown>;
        if (packet.type==="route" && typeof packet.from==="string") void this.endpoint.receive(packet.from,packet.frame);
        else if (packet.type==="unavailable" && typeof packet.peer==="string") this.endpoint.unavailable(packet.peer);
      } catch { socket.close(1008,"Invalid transport frame"); }
    });
    // Protocol ping/pong is handled by Cloudflare without waking the DO or SQL.
    let alive=true;
    socket.on("pong",() => { alive=true; });
    this.heartbeat=setInterval(() => {
      if (!alive) { socket.terminate();return; }
      alive=false;if (socket.readyState===WebSocket.OPEN) socket.ping();
    },30000);
    this.heartbeat.unref();
    socket.once("close",() => {
      clearInterval(this.heartbeat);this.endpoint.clear();
      if (!this.stopped) this.scheduleReconnect();
    });
  }
  private scheduleReconnect() {
    clearTimeout(this.reconnect);
    const delay=this.backoff;this.backoff=Math.min(this.backoff*2,60000);
    this.reconnect=setTimeout(() => { void this.connect().catch(() => {}); },delay);
    this.reconnect.unref();
  }
  close() {
    this.stopped=true;clearTimeout(this.reconnect);clearInterval(this.heartbeat);
    this.endpoint.clear();this.socket?.close(1000,"Gateway stopped");
  }
}
