import {readFile} from "node:fs/promises";
import {resolve,dirname} from "node:path";
import {fileURLToPath} from "node:url";
import assert from "node:assert/strict";
import {canonical} from "../../server/src/wire.js";
import {verifyPacket} from "../../server/src/signing.js";
import {suite,unb64,verifyDual,bytes,text} from "../../server/src/live/crypto.js";
const root=dirname(fileURLToPath(import.meta.url));
const f=JSON.parse(await readFile(resolve(root,"fixtures.json"),"utf8"));
assert.ok(process.argv.length>2,"Supply at least one native probe output path");
for(const path of process.argv.slice(2)) {
  const p=JSON.parse(await readFile(path,"utf8"));
  assert.ok(verifyPacket(p.lanPublicKey,"intercom-v4/fixture",f.body,p.lanSignature),path+": Ed25519");
  assert.ok(await verifyDual(p.card,canonical(f.body),p.dualSignature),path+": dual signatures");
  const s=suite(),key=await s.DeserializePrivateKey(unb64(f.hpke.privateKey));
  const recipient=await s.SetupRecipient(key,unb64(p.enc),{info:unb64(f.hpke.info)});
  assert.equal(text(await recipient.Open(unb64(p.ciphertext),unb64(f.hpke.aad))),text(unb64(f.hpke.plaintext)),path+": HPKE");
  console.log(`${path}: Node verified Ed25519, ML-DSA-65 and hybrid HPKE`);
}
