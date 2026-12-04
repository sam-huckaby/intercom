import { createPublicKey,verify } from "node:crypto";
import { z } from "zod";
import { VERSION } from "./protocol.js";
import {unb64} from "./live/crypto.js";
import {strictJson} from "./wire.js";

export const releaseSchema = z.object({
  version:z.string().regex(/^\d+\.\d+\.\d+$/), sequence:z.number().int().positive(),
  protocol:z.literal(4), nodeMajor:z.literal(24),
  database:z.object({ schema:z.literal(1) }).strict(),
  changelog:z.string().min(1).max(32000),
  artifacts:z.array(z.object({
    platform:z.enum(["linux-arm64","linux-x64"]),
    url:z.url().max(2000),sha256:z.string().regex(/^[0-9a-f]{64}$/),
    bytes:z.number().int().positive().max(250*1024*1024),
  }).strict()).min(1).max(2),
}).strict().refine(r => new Set(r.artifacts.map(a => a.platform)).size === r.artifacts.length);
export type Release = z.infer<typeof releaseSchema>;
export const signedReleaseSchema = z.object({
  payload:z.string().max(100000),signature:z.string().max(100),pqSignature:z.string().max(5000),
}).strict();
export type SignedRelease = z.infer<typeof signedReleaseSchema>;
export function verifyRelease(input:unknown,keyPem:string): { signed:SignedRelease; release:Release } {
  const signed = signedReleaseSchema.parse(input);
  const trust=z.object({ v:z.literal(4),ed:z.string().max(200),pq:z.string().max(3000) }).passthrough().parse(JSON.parse(keyPem));
  const ed=createPublicKey({ key:Buffer.from(unb64(trust.ed)),format:"der",type:"spki" });
  const pq=createPublicKey({ key:Buffer.from(unb64(trust.pq)),format:"der",type:"spki" });
  if (ed.asymmetricKeyType!=="ed25519" || pq.asymmetricKeyType!=="ml-dsa-65") throw new Error("Dual Ed25519 + ML-DSA-65 release trust is required");
  const payload = Buffer.from(unb64(signed.payload)).toString();
  const a=verify(null,Buffer.from(payload),ed,unb64(signed.signature));
  const b=verify(null,Buffer.from(payload),pq,unb64(signed.pqSignature));
  if (!a || !b) throw new Error("Both release signatures must verify");
  return { signed,release:releaseSchema.parse(strictJson(payload)) };
}
export function validateDownloadUrl(url:string,allowHttp = false) {
  const u = new URL(url);
  if (u.username || u.password || u.hash) throw new Error("Download URL cannot contain credentials or a fragment");
  if (u.protocol !== "https:" && !(allowHttp && u.protocol === "http:" && ["127.0.0.1","localhost","[::1]"].includes(u.hostname))) throw new Error("HTTPS is required for releases");
}
export function newer(release:Release,currentVersion = VERSION,currentSequence = 3) {
  const a = release.version.split(".").map(Number), b = currentVersion.split(".").map(Number);
  const greater = a[0] > b[0] || a[0] === b[0] && (a[1] > b[1] || a[1] === b[1] && a[2] > b[2]);
  return greater && release.sequence > currentSequence;
}
