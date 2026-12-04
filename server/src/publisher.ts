import { readFile, writeFile, mkdir, cp, mkdtemp, rm, lstat, readdir } from "node:fs/promises";
import { resolve, join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import * as tar from "tar";
import { releaseSchema, validateDownloadUrl, type Release } from "./releases.js";
import { VERSION, sha256 } from "./protocol.js";
import { createIdentity,signDual,type Identity } from "./live/crypto.js";
import {canonical} from "./wire.js";

export async function signRelease(release:Release,keyPath:string) {
  const payload = canonical(releaseSchema.parse(release));
  const identity=JSON.parse(await readFile(keyPath,"utf8")) as Identity;
  const signature=await signDual(identity,payload);
  return { payload:Buffer.from(payload).toString("base64url"),signature:signature.ed,pqSignature:signature.pq };
}
async function files(root:string,prefix = ""):Promise<string[]> {
  const result:string[] = [];
  for (const name of await readdir(join(root,prefix))) {
    const relative = prefix ? `${prefix}/${name}` : name;
    const info = await lstat(join(root,relative));
    if (info.isSymbolicLink()) continue; // Runtime is launched with node; .bin links are unnecessary.
    if (info.isDirectory()) result.push(...await files(root,relative));
    else if (info.isFile()) result.push(relative);
  }
  return result.sort();
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.umask(0o077);
  const [command,...args] = process.argv.slice(2);
  if (command === "keygen") {
    if (!args[0]) throw new Error("Usage: publisher keygen /private/path/release-key.json");
    const path = resolve(args[0]),identity=await createIdentity("Intercom release publisher");
    await mkdir(dirname(path),{ recursive:true,mode:0o700 });
    await writeFile(path,JSON.stringify(identity),{ flag:"wx",mode:0o600 });
    await writeFile(`${path}.pub`,JSON.stringify(identity.card),{ flag:"wx",mode:0o644 });
    console.log(`Created release signing key and public key at ${path} and ${path}.pub`);
  } else if (command === "pack") {
    const [keyPath,url,sequenceString,changelogPath,outDir] = args;
    if (!keyPath || !url || !sequenceString || !changelogPath || !outDir) throw new Error("Usage: publisher pack KEY ARTIFACT_HTTPS_URL SEQUENCE CHANGELOG_FILE OUTPUT_DIR");
    if (process.platform !== "linux" || !["arm64","x64"].includes(process.arch)) throw new Error("Build release artifacts on the target Linux architecture (native or container)");
    validateDownloadUrl(url);
    const repo = resolve(dirname(fileURLToPath(import.meta.url)),"../..");
    const staging = await mkdtemp(join(tmpdir(),"intercom-release-"));
    try {
      await mkdir(join(staging,"server/relay"),{ recursive:true });
      for (const file of ["package.json","package-lock.json","server/package.json","server/relay/package.json"]) await cp(join(repo,file),join(staging,file));
      await cp(join(repo,"server/dist"),join(staging,"server/dist"),{ recursive:true });
      execFileSync("npm",["ci","--omit=dev","--ignore-scripts"],{ cwd:staging,stdio:"inherit" });
      const out = resolve(outDir);await mkdir(out,{ recursive:true });
      const archive = join(out,`intercom-${VERSION}-linux-${process.arch}.tar.gz`);
      await tar.c({ file:archive,cwd:staging,gzip:true,portable:true,noMtime:true,noDirRecurse:true },await files(staging));
      const bytes = await readFile(archive);
      const release:Release = {
        version:VERSION,sequence:Number(sequenceString),protocol:4,nodeMajor:24,
        database:{ schema:1 },changelog:await readFile(changelogPath,"utf8"),
        artifacts:[{ platform:`linux-${process.arch}` as "linux-arm64"|"linux-x64",url,sha256:sha256(bytes),bytes:bytes.length }],
      };
      await writeFile(join(out,"release.json"),JSON.stringify(await signRelease(release,resolve(keyPath)),null,2),{ flag:"wx",mode:0o644 });
      console.log(`Packaged ${archive} and signed release.json. Upload these exact bytes; never replace a published release.`);
    } finally { await rm(staging,{ recursive:true,force:true }); }
  } else throw new Error("Commands: keygen, pack");
}
