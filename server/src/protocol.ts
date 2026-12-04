import { createHash } from "node:crypto";
import { z } from "zod";

export const VERSION = "0.3.0";
export const PROTOCOL = 4;
export const capsSchema = z.object({
  composeText: z.boolean(), captureAudio: z.boolean(), captureImage: z.boolean(),
  captureVideo: z.boolean(), displayText: z.boolean(), displayImages: z.boolean(),
  playAudio: z.boolean(), playVideo: z.boolean(),
}).strict();
export const remoteMessageSchema = z.object({
  kind: z.literal("message"), id: z.uuid(), sourceId: z.uuid(), destinationId: z.uuid(),
  text: z.string().max(16000), createdAt: z.number().int().positive(),
  attachment: z.object({
    mime: z.enum(["image/jpeg","image/png","image/webp","audio/mpeg","audio/mp4","audio/ogg","audio/wav","video/mp4","video/webm"]),
    base64: z.string().max(11_184_811).regex(/^[A-Za-z0-9_-]+$/),
    size:z.number().int().min(1).max(8*1024*1024),sha256:z.string().regex(/^[0-9a-f]{64}$/),
  }).strict().optional(),
}).strict().refine(m => m.text.trim().length || m.attachment);
export const snapshotSchema = z.object({
  kind: z.literal("policy"), version: z.number().int().min(0),
  devices: z.array(z.object({ id: z.uuid(), name: z.string().min(1).max(80), capabilities: capsSchema }).strict()).max(200),
  routes: z.array(z.object({
    localId: z.uuid(), remoteId: z.uuid(), send: z.boolean(), receive: z.boolean(),
  }).strict()).max(2000),
  attachmentBytes:z.number().int().min(0).max(8*1024*1024),
}).strict();
export const sha256 = (value: string | Uint8Array) => createHash("sha256").update(value).digest("hex");
