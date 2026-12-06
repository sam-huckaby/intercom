import {lstatSync,readdirSync,readFileSync,realpathSync,unlinkSync,rmdirSync} from "node:fs";
import {basename,join,resolve} from "node:path";
import {fileURLToPath} from "node:url";

const files=["data.tar","runtime.tar","release.json"];
const snapshotName=/^update-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z-[A-Za-z0-9]{6}$/;
const commit=/^[a-f0-9]{40,64}$/;

// Deliberately no recursive delete: only the three recognized files in a
// validated updater snapshot may be removed. Unfamiliar contents are preserved.
export function pruneBackups(root,current,repo,data) {
  root=realpathSync(root);
  if(resolve(current)!==join(root,basename(current)))throw new Error("Current snapshot must be directly within the backup root");
  function inspect(name) {
    if(!snapshotName.test(name))return null;
    const path=join(root,name);
    if(!lstatSync(path).isDirectory() || lstatSync(path).isSymbolicLink())return null;
    const entries=readdirSync(path);
    if(entries.length!==files.length || !files.every(file=>entries.includes(file) && lstatSync(join(path,file)).isFile()))return null;
    if(lstatSync(join(path,"release.json")).size>16384)return null;
    const metadata=JSON.parse(readFileSync(join(path,"release.json"),"utf8"));
    if(metadata.repo!==repo || metadata.data!==data || metadata.unit!=="intercom.service" ||
      !commit.test(metadata.oldCommit) || !commit.test(metadata.target) ||
      !Number.isFinite(Date.parse(metadata.createdAt)))return null;
    return {path,name,time:Date.parse(metadata.createdAt)};
  }
  const snapshots=[];
  for(const name of readdirSync(root)) {
    try {const snapshot=inspect(name);if(snapshot)snapshots.push(snapshot);}
    catch{/* Unreadable, malformed or incomplete backups are never deleted. */}
  }
  if(!snapshots.some(s=>s.path===current))throw new Error("Current snapshot is not recognized; refusing to prune anything");
  const older=snapshots.filter(s=>s.path!==current).sort((a,b)=>b.time-a.time || b.name.localeCompare(a.name));
  const removed=[];
  for(const snapshot of older.slice(2)) {
    if(!inspect(snapshot.name))throw new Error("Snapshot changed during retention; cleanup stopped");
    for(const file of files)unlinkSync(join(snapshot.path,file));
    rmdirSync(snapshot.path);
    removed.push(snapshot.name);
  }
  return removed;
}

if(process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  try {
    if(process.argv.length!==6)throw new Error("Expected backup root, current snapshot, checkout and data directory");
    const removed=pruneBackups(...process.argv.slice(2));
    console.log(`Backup retention: kept at most 3 completed updater snapshots; removed ${removed.length} older snapshot(s). Unrecognized/incomplete directories were left untouched.`);
  }catch(error){console.error(`Backup retention failed: ${error.message}`);process.exitCode=1;}
}
