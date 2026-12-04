import { z } from "zod";
import { setting,type DB } from "./database.js";
import { GatewayError } from "./errors.js";

export const MAX_ATTACHMENT_BYTES=8*1024*1024;
export const CHUNK_BYTES=48*1024;
export const policySchema=z.object({
  deliveryHours:z.number().int().min(24).max(8760),
  attachmentBytes:z.number().int().min(0).max(MAX_ATTACHMENT_BYTES),
  archiveBytes:z.number().int().min(1024).max(1024**4),
  pendingMessages:z.number().int().min(1).max(100000),
}).strict();
export function deliveryPolicy(db:DB) {
  return policySchema.parse(JSON.parse(setting(db,"delivery_policy") ?? JSON.stringify({
    deliveryHours:24,attachmentBytes:2*1024*1024,archiveBytes:1024**3,pendingMessages:10000,
  })));
}
export function ensureCapacity(db:DB,bytes:number,attachmentBytes:number) {
  const policy=deliveryPolicy(db);
  if (attachmentBytes>policy.attachmentBytes) throw new GatewayError(413,"ATTACHMENT_TOO_LARGE");
  const local=db.prepare("SELECT coalesce(sum(length(CAST(text AS BLOB))+coalesce(length(media),0)),0) AS n FROM messages").get()!;
  const remote=db.prepare("SELECT coalesce(sum(length(CAST(text AS BLOB))+coalesce(length(media),0)),0) AS n FROM network_messages").get()!;
  const count=db.prepare(`SELECT
    (SELECT count(*) FROM messages WHERE outcome='accepted' AND delivered_at IS NULL AND canceled_at IS NULL AND expires_at>?) +
    (SELECT count(*) FROM network_messages WHERE outcome IN('accepted','attempting','unconfirmed') AND delivered_at IS NULL AND canceled_at IS NULL AND expires_at>?) AS n`).get(Date.now(),Date.now())!;
  if (Number(local.n)+Number(remote.n)+bytes>policy.archiveBytes || Number(count.n)>=policy.pendingMessages) throw new GatewayError(507,"STORAGE_FULL");
}
export function deliveryState(row:Record<string,unknown>) {
  if (row.opened_at) return "opened";
  if (row.delivered_at) return "delivered";
  if (row.canceled_at) return "canceled";
  if (Number(row.expires_at)<=Date.now()) return "expired";
  return "pending";
}
export function eligible(row:Record<string,unknown>) {
  return !row.canceled_at && Number(row.expires_at)>Date.now() && !row.purged_at;
}
