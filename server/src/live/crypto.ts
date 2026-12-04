/**
 * Portable native-only PQ operations. No JS cryptographic primitive fallback.
 * HPKE supplies the specified hybrid combiner, KDF, nonce management and AEAD.
 */
import { CipherSuite, KEM_MLKEM768_X25519, KDF_HKDF_SHA256, AEAD_AES_256_GCM } from "hpke";
import { z } from "zod";
import {canonical} from "../wire.js";

export const SUITE = "intercom-v4/MLKEM768-X25519/HKDF-SHA256/AES256GCM/Ed25519+MLDSA65";
export const MAX_RPC_BYTES = 12 * 1024 * 1024;
export const CHUNK_BYTES = 48 * 1024;
export const bytes = (value:string) => new TextEncoder().encode(value);
export const text = (value:Uint8Array) => new TextDecoder("utf-8",{ fatal:true,ignoreBOM:false }).decode(value);
export function b64(value:Uint8Array|ArrayBuffer) {
  const data = value instanceof Uint8Array ? value : new Uint8Array(value);
  let s = "";
  for (let i=0;i<data.length;i+=8192) s += String.fromCharCode(...data.subarray(i,i+8192));
  return btoa(s).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
export function unb64(value:string) {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("Invalid base64url");
  const result=Uint8Array.from(atob(value.replace(/-/g,"+").replace(/_/g,"/")),c => c.charCodeAt(0));
  if(b64(result)!==value) throw new Error("Noncanonical base64url");
  return result;
}
export const cardSchema = z.object({
  v:z.literal(4), suite:z.literal(SUITE), id:z.uuid(),name:z.string().min(1).max(80),
  ed:z.string().max(200),pq:z.string().max(3000),
}).strict();
export type Card = z.infer<typeof cardSchema>;
export type Identity = { card:Card;edPrivate:string;pqPrivate:string };
export type DualSignature = { ed:string;pq:string };
export const suite = () => new CipherSuite(KEM_MLKEM768_X25519,KDF_HKDF_SHA256,AEAD_AES_256_GCM);
async function keypair(algorithm:string,usages:("sign"|"verify")[]) {
  const keys = await crypto.subtle.generateKey(algorithm,true,usages);
  if (!("privateKey" in keys)) throw new Error("Native PQ support unavailable");
  return keys;
}
async function exportBytes(format:"spki"|"pkcs8",key:CryptoKey) {
  const exported=await crypto.subtle.exportKey(format,key);
  if (!(exported instanceof ArrayBuffer)) throw new Error("Native key export returned an unexpected format");
  return b64(exported);
}
export async function createIdentity(name:string,id = crypto.randomUUID()):Promise<Identity> {
  try {
    const [ed,pq] = await Promise.all([keypair("Ed25519",["sign","verify"]),keypair("ML-DSA-65",["sign","verify"])]);
    return {
      card:{ v:4,suite:SUITE,id,name,ed:await exportBytes("spki",ed.publicKey),pq:await exportBytes("spki",pq.publicKey) },
      edPrivate:await exportBytes("pkcs8",ed.privateKey),
      pqPrivate:await exportBytes("pkcs8",pq.privateKey),
    };
  } catch { throw new Error("Native Ed25519 and ML-DSA-65 are required; this runtime is unsupported"); }
}
export async function signDual(identity:Identity,data:string):Promise<DualSignature> {
  const ed = await crypto.subtle.importKey("pkcs8",unb64(identity.edPrivate),"Ed25519",false,["sign"]);
  const pq = await crypto.subtle.importKey("pkcs8",unb64(identity.pqPrivate),"ML-DSA-65",false,["sign"]);
  const [a,b] = await Promise.all([crypto.subtle.sign("Ed25519",ed,bytes(data)),crypto.subtle.sign("ML-DSA-65",pq,bytes(data))]);
  return { ed:b64(a),pq:b64(b) };
}
export async function verifyDual(card:Card,data:string,signature:DualSignature) {
  try {
    cardSchema.parse(card);
    if (unb64(signature.ed).length !== 64 || unb64(signature.pq).length !== 3309) return false;
    const ed = await crypto.subtle.importKey("spki",unb64(card.ed),"Ed25519",false,["verify"]);
    const pq = await crypto.subtle.importKey("spki",unb64(card.pq),"ML-DSA-65",false,["verify"]);
    const [a,b] = await Promise.all([crypto.subtle.verify("Ed25519",ed,unb64(signature.ed),bytes(data)),crypto.subtle.verify("ML-DSA-65",pq,unb64(signature.pq),bytes(data))]);
    return a && b;
  } catch { return false; }
}
export async function fingerprint(card:Card) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-384",bytes(canonical(cardSchema.parse(card)))));
  return Array.from(digest,b => b.toString(16).padStart(2,"0")).join("").match(/.{1,4}/g)!.join(" ");
}
export async function nativeCapabilities() {
  const i = await createIdentity("capability-check");
  if (!await verifyDual(i.card,"probe",await signDual(i,"probe"))) throw new Error("Native signature self-test failed");
  const s = suite(),keys = await s.GenerateKeyPair();
  const encrypted = await s.Seal(keys.publicKey,bytes("probe"));
  if (text(await s.Open(keys.privateKey,encrypted.encapsulatedSecret,encrypted.ciphertext)) !== "probe") throw new Error("Native hybrid HPKE self-test failed");
}
