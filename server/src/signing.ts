import { createPrivateKey,createPublicKey,generateKeyPairSync,sign,verify,randomBytes } from "node:crypto";
import { canonical } from "./wire.js";
import { setting,setSetting,type DB } from "./database.js";
import { sha256 } from "./protocol.js";

export const nonce=() => randomBytes(32).toString("base64url");
export function signingKey() {
  const pair=generateKeyPairSync("ed25519");
  return { publicKey:pair.publicKey.export({type:"spki",format:"der"}).toString("base64url"),
    privateKey:pair.privateKey.export({type:"pkcs8",format:"der"}).toString("base64url") };
}
export type SigningKey=ReturnType<typeof signingKey>;
export function signPacket(key:SigningKey,context:string,value:unknown) {
  return sign(null,Buffer.from(canonical([context,value])),createPrivateKey({key:Buffer.from(key.privateKey,"base64url"),type:"pkcs8",format:"der"})).toString("base64url");
}
export function verifyPacket(publicKey:string,context:string,value:unknown,signature:string) {
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(publicKey) || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
    const encoded=Buffer.from(publicKey,"base64url"),sig=Buffer.from(signature,"base64url");
    if(encoded.toString("base64url")!==publicKey || sig.toString("base64url")!==signature) return false;
    const key=createPublicKey({key:encoded,type:"spki",format:"der"});
    return key.asymmetricKeyType==="ed25519" && key.export({type:"spki",format:"der"}).equals(encoded) &&
      verify(null,Buffer.from(canonical([context,value])),key,sig);
  } catch { return false; }
}
export function gatewayKey(db:DB):SigningKey {
  const existing=setting(db,"lan_signing_key");if (existing) return JSON.parse(existing) as SigningKey;
  const key=signingKey();setSetting(db,"lan_signing_key",JSON.stringify(key));return key;
}
export const keyFingerprint=(publicKey:string) => sha256(Buffer.from(publicKey,"base64url"));
