/** Test keys only. Never use fixtures as deployed identities. Run with tsx. */
import {writeFile,readFile} from "node:fs/promises";
import {resolve,dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {canonical} from "../../server/src/wire.js";
import {signingKey,signPacket} from "../../server/src/signing.js";
import {createIdentity,signDual,suite,b64,bytes,SUITE} from "../../server/src/live/crypto.js";
const root=dirname(fileURLToPath(import.meta.url));
const lan=signingKey(),identity=await createIdentity("Fixture gateway","00000000-0000-4000-8000-000000000001");
const body={protocol:4,requestId:"00000000-0000-4000-8000-000000000002",text:"Dinner 🍽️ / é e\u0301",at:1796400000000};
const hpke=suite(),keys=await hpke.GenerateKeyPair(true);
const info=bytes("intercom-fixture-info"),aad=bytes("intercom-fixture-aad"),plaintext=bytes("Intercom cross-language payload");
const sender=await hpke.SetupSender(keys.publicKey,{info});
const ciphertext=await sender.ctx.Seal(plaintext,aad);
const fixtures={
  warning:"PUBLIC TEST KEYS ONLY — NEVER DEPLOY",protocol:4,suite:SUITE,
  canonical:[
    {input:'{"z":1,"a":[true,null,"hello"]}',output:'{"a":[true,null,"hello"],"z":1}'},
    {input:'{"€":1,"\\r":2,"😀":3,"דּ":4}',output:canonical({"€":1,"\r":2,"😀":3,"דּ":4})},
    {input:'{"x":"é é / \\" \\\\ \\b\\n","n":9007199254740991}',output:canonical({x:'é é / " \\ \b\n',n:9007199254740991})},
    {input:'{"n":-0,"a":1e3}',output:'{"a":1000,"n":0}'},
  ],
  invalid:['{"a":1,"\\u0061":2}','{"x":"\\ud800"}','[1,]','{"a":NaN}','{}{}'],
  body,lan:{...lan,signature:signPacket(lan,"intercom-v4/fixture",body)},
  relay:{card:identity.card,signature:await signDual(identity,canonical(body))},
  hpke:{privateKey:b64(await hpke.SerializePrivateKey(keys.privateKey)),publicKey:b64(await hpke.SerializePublicKey(keys.publicKey)),
    info:b64(info),aad:b64(aad),plaintext:b64(plaintext),enc:b64(sender.encapsulatedSecret),ciphertext:b64(ciphertext)},
};
const path=resolve(root,"fixtures.json");
if(!process.argv.includes("--write")) {
  await readFile(path);console.log("Fixtures exist. Use --write explicitly to replace PUBLIC TEST vectors.");
}else {await writeFile(path,JSON.stringify(fixtures,null,2)+"\n");console.log("Wrote PUBLIC TEST fixtures.");}
