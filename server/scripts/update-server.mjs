#!/usr/bin/env node
import {spawnSync} from "node:child_process";
import {accessSync,constants,openSync,closeSync,writeFileSync,unlinkSync,realpathSync,statSync} from "node:fs";
import {dirname,isAbsolute,join,relative,resolve} from "node:path";
import {fileURLToPath} from "node:url";

const project=resolve(dirname(fileURLToPath(import.meta.url)),"../..");
const unit="intercom.service";
const inside=(parent,child)=>child===parent || (!relative(parent,child).startsWith("..") && !isAbsolute(relative(parent,child)));

function commandRunner(cwd) {
  return (command,args=[],options={})=>{
    const result=spawnSync(command,args,{
      cwd,encoding:"utf8",timeout:options.timeout ?? 600000,maxBuffer:16*1024*1024,
      env:process.env,input:options.input,
      stdio:[options.input===undefined ? "inherit" : "pipe",options.discard ? "ignore" : options.capture ? "pipe" : "inherit","pipe"],
    });
    if(result.error || result.status!==0) {
      // /proc process environment contains credentials. Never include its
      // output (or the exception payload) in diagnostics.
      const detail=options.sensitive ? "" : (result.stderr ?? "").trim();
      throw new Error(`${command} ${options.sensitive ? "(private process inspection)" : args.join(" ")} failed${detail ? `: ${detail}` : ""}`);
    }
    if(result.stderr && !options.sensitive)process.stderr.write(result.stderr);
    return (result.stdout ?? "").trim();
  };
}

async function probe(url) {
  const response=await fetch(url,{signal:AbortSignal.timeout(3000),redirect:"error"});
  if(!response.ok)throw new Error("Health endpoint returned an error");
  const body=await response.json();
  if(body.status!=="ok" || body.protocol!==4 || body.schema!==1)throw new Error("Unexpected gateway health response");
}

/** Dependencies are injectable for isolated tests; the CLI always uses real
 * commands, Linux, the current checkout and the normal user's sudo prompts. */
export async function updateServer({
  repo=project,env=process.env,platform=process.platform,nodeVersion=process.versions.node,
  uid=process.getuid?.(),run=commandRunner(repo),health=probe,
  sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms)),log=console.log,check=false,rebuild=false,
}={}) {
  if(platform!=="linux")throw new Error("This command is for the Linux systemd server, not a development Mac.");
  if(uid===0)throw new Error("Run npm run update:server as the checkout owner, not sudo npm. Only service/backup operations use sudo.");
  const [major,minor]=nodeVersion.split(".").map(Number);
  if(major!==24 || minor<14)throw new Error("Node 24.14+ within Node 24 is required.");
  repo=realpathSync(repo);
  const branch=env.INTERCOM_UPDATE_BRANCH ?? "main";
  if(!isAbsolute(env.INTERCOM_UPDATE_DATA_DIR ?? "/var/lib/intercom"))throw new Error("Data directory must be absolute.");
  const data=realpathSync(env.INTERCOM_UPDATE_DATA_DIR ?? "/var/lib/intercom");
  if(!statSync(data).isDirectory())throw new Error("Data path must be a dedicated directory.");
  let backupRoot=resolve(env.INTERCOM_UPDATE_BACKUP_DIR ?? "/var/backups/intercom");
  if(!isAbsolute(env.INTERCOM_UPDATE_BACKUP_DIR ?? "/var/backups/intercom"))throw new Error("Backup directory must be absolute.");
  if(inside(repo,data) || inside(data,repo) || ["/","/var","/var/lib","/etc","/home"].includes(data))
    throw new Error("Use a dedicated data directory outside the checkout.");
  if(inside(data,backupRoot) || inside(repo,backupRoot) || inside(backupRoot,data))
    throw new Error("Backup directory must be separate from the data directory and checkout.");
  for(const path of [repo,join(repo,"server")])accessSync(path,constants.W_OK);
  const git=(...args)=>run("git",args,{capture:true});
  const sudo=(...args)=>run("sudo",args,{capture:true});
  const show=property=>run("systemctl",["show",unit,`--property=${property}`,"--value"],{capture:true});
  if(realpathSync(git("rev-parse","--show-toplevel"))!==repo)throw new Error("Not the expected repository root.");
  const common=realpathSync(resolve(repo,git("rev-parse","--git-common-dir")));
  const lock=join(common,"intercom-server-update.lock");
  let fd;
  try {fd=openSync(lock,"wx",0o600);writeFileSync(fd,`${process.pid}\n`);}
  catch(error){if(fd!==undefined){closeSync(fd);unlinkSync(lock);}throw new Error(`Cannot acquire update lock: ${lock}. Another update may be active; do not remove a live lock.`,{cause:error});}
  let stopped=false,mutating=false,backup,backupComplete=false,oldCommit,target;
  try {
    function clean() {
      if(git("status","--porcelain=v1","--untracked-files=normal"))throw new Error("Checkout has local changes. Commit or preserve them first; nothing will be discarded.");
      if(git("branch","--show-current")!==branch)throw new Error(`Expected checked-out branch ${branch}; detached HEADs/other branches are refused.`);
    }
    clean();
    oldCommit=git("rev-parse","HEAD");
    const remote=git("config","--get",`branch.${branch}.remote`);
    const merge=git("config","--get",`branch.${branch}.merge`);
    if(remote==="." || !remote || merge!==`refs/heads/${branch}`)throw new Error(`Branch ${branch} must track the same branch on a remote.`);
    log(`Fetching ${remote}/${branch}…`);
    git("fetch","--no-tags","--",remote,merge);
    target=git("rev-parse","FETCH_HEAD");
    try {git("merge-base","--is-ancestor",oldCommit,target);}
    catch {throw new Error("Remote update is not a fast-forward (local branch is ahead or diverged). Resolve it manually; the service was not stopped.");}
    if(oldCommit===target && !rebuild){log(`Already current: ${oldCommit}. No service changes. Use --rebuild if this checkout was pulled manually but not built.`);return;}
    if(show("ActiveState")!=="active")throw new Error(`${unit} must already be active before updating.`);
    if(realpathSync(show("WorkingDirectory"))!==join(repo,"server"))throw new Error("Service WorkingDirectory does not match this checkout's server directory.");
    const pid=show("MainPID");
    if(!/^[1-9]\d*$/.test(pid))throw new Error("Cannot identify the running gateway process.");
    // Authenticate once before downtime. Never run npm, git or build scripts as root.
    run("sudo",["-v"]);
    const argv=run("sudo",["cat",`/proc/${pid}/cmdline`],{capture:true,sensitive:true}).split("\0");
    if(!argv[0]?.split("/").at(-1)?.match(/^node(js)?$/) || !argv[1] ||
      resolve(repo,"server",argv[1])!==join(repo,"server/dist/main.js"))
      throw new Error("Service must run node server/dist/main.js directly. Managed/container/wrapper services are not supported.");
    const processEnv=Object.fromEntries(run("sudo",["cat",`/proc/${pid}/environ`],{capture:true,sensitive:true})
      .split("\0").filter(Boolean).map(entry=>{const i=entry.indexOf("=");return [entry.slice(0,i),entry.slice(i+1)];}));
    const database=sudo("realpath","--canonicalize-existing","--",resolve(repo,"server",processEnv.INTERCOM_DB ?? "data/gateway.sqlite"));
    if(!inside(data,database))throw new Error("Running gateway database is outside the backup data directory. Set INTERCOM_UPDATE_DATA_DIR to its dedicated data directory.");
    if(processEnv.INTERCOM_UPDATE_DIR)throw new Error("Managed updates are configured; refuse to compete with the managed updater.");
    const port=processEnv.PORT ?? "3210";
    if(!/^\d+$/.test(port) || Number(port)<1 || Number(port)>65535)throw new Error("Invalid running gateway port.");
    if(!["127.0.0.1","0.0.0.0"].includes(processEnv.INTERCOM_HOST ?? "127.0.0.1"))throw new Error("Expected an IPv4 loopback-accessible gateway.");
    const url=`http://127.0.0.1:${port}/api/health`;
    await health(url);
    // Ensure resolved backup paths cannot recurse through a symlink into live
    // data. The directory is root-owned/private, but the caller is not root.
    const resolvedBackup=sudo("realpath","--canonicalize-missing","--",backupRoot);
    if(inside(data,resolvedBackup) || inside(repo,resolvedBackup) || inside(resolvedBackup,data))
      throw new Error("Resolved backup directory overlaps data or checkout.");
    backupRoot=resolvedBackup;
    sudo("install","-d","-o","root","-g","root","-m","0700","--",backupRoot);
    const dataKiB=Number(sudo("du","-sk","--",data).split(/\s+/)[0]);
    const availableKiB=Number(sudo("df","-Pk","--",backupRoot).split("\n").at(-1).trim().split(/\s+/)[3]);
    const runtimeKiB=Number(run("du",["-sk","--",join(repo,"server/dist")],{capture:true}).split(/\s+/)[0]);
    if(!Number.isFinite(dataKiB+availableKiB+runtimeKiB) || availableKiB<(dataKiB+runtimeKiB)*1.2+65536)
      throw new Error("Insufficient backup space (need data/runtime size plus 20% and 64 MiB).");
    log(`Update ${oldCommit} → ${target}\nService: ${unit}\nData: ${data}\nHealth: ${url}`);
    if(check){log("Preflight passed. No stop, backup, checkout update, build or restart performed.");return;}
    clean();
    if(git("rev-parse","HEAD")!==oldCommit)throw new Error("Checkout changed during preflight; retry.");
    // Set before stop: even a partially failed stop needs a best-effort restart
    // while code/dependencies are still untouched.
    stopped=true;
    run("sudo",["systemctl","stop",unit]);
    if(show("ActiveState")!=="inactive" || show("MainPID")!=="0")throw new Error("Service did not stop cleanly; refusing to back up or change code.");
    backup=sudo("mktemp","-d",`--tmpdir=${backupRoot}`,`update-${new Date().toISOString().replace(/[:.]/g,"-")}-XXXXXX`);
    log(`Creating private recovery snapshot: ${backup}`);
    sudo("tar","--create","--file",join(backup,"data.tar"),"--directory",data,"--",".");
    run("sudo",["tar","--list","--file",join(backup,"data.tar")],{discard:true});
    sudo("tar","--create","--file",join(backup,"runtime.tar"),"--directory",repo,"--",
      "server/dist","package.json","package-lock.json","server/package.json");
    run("sudo",["tar","--list","--file",join(backup,"runtime.tar")],{discard:true});
    run("sudo",["tee",join(backup,"release.json")],{capture:true,input:JSON.stringify({oldCommit,target,repo,data,unit,createdAt:new Date().toISOString()},null,2)+"\n"});
    backupComplete=true;
    clean();
    if(git("rev-parse","HEAD")!==oldCommit)throw new Error("Checkout changed during backup; refusing to merge.");
    // Past this point npm ci/build may have removed the previous runtime.
    // Never blindly restart, reset git or restore a database on failure.
    mutating=true;
    run("git",["merge","--ff-only",target]);
    run("npm",["ci","--include=dev"]);
    run("npm",["run","build"]);
    run("sudo",["systemctl","start",unit]);
    let healthy=false;
    for(let attempt=0;attempt<15;attempt++) {
      try {
        if(show("ActiveState")!=="active")throw new Error("Service is not active");
        await health(url);healthy=true;break;
      }catch{await sleep(2000);}
    }
    if(!healthy)throw new Error("Gateway did not become healthy within the startup window.");
    stopped=false;
    // Retention is post-success only. A cleanup failure must not stop a healthy
    // gateway, and must be visible rather than silently allowing accumulation.
    try {
      run("sudo",[process.execPath,join(repo,"server/scripts/prune-server-backups.mjs"),backupRoot,backup,repo,data]);
    }catch(error){log(`WARNING: Gateway is healthy, but backup cleanup failed. More than 3 snapshots may remain. ${error.message}`);}
    log(`Updated successfully.\nInstalled commit: ${git("rev-parse","HEAD")}\nRecovery snapshot: ${backup}\nRefresh the gateway admin page.`);
  }catch(error) {
    if(stopped) {
      try {
        run("sudo",["systemctl",mutating ? "stop" : "start",unit]);
        log(mutating ? "Failed candidate stopped. Service is left stopped; recovery requires operator action." :
          "Source/dependencies were not changed; requested restart of the previous gateway.");
      }catch{log("Could not restore a safe service state. Check sudo systemctl status intercom.service immediately.");}
    }
    if(backup)log(`Recovery snapshot: ${backup}${backupComplete ? "" : " (INCOMPLETE — do not restore blindly)"}\nPrevious commit: ${oldCommit}\nCandidate commit: ${target}`);
    log("No automatic git reset or database restore was performed. See server/DEPLOYMENT.md for recovery.");
    throw error;
  }finally {
    closeSync(fd);unlinkSync(lock);
  }
}

if(process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  const args=process.argv.slice(2);
  if(args.length===1 && ["--help","-h"].includes(args[0])) {
    console.log("Usage: npm run update:server -- [--check] [--rebuild]\n--check: preflight only. --rebuild: also back up/build/restart an already-current checkout.\nLinux/systemd only. Run as checkout owner; sudo prompts for service and private backups.\nOverrides: INTERCOM_UPDATE_BRANCH (main), INTERCOM_UPDATE_DATA_DIR (/var/lib/intercom), INTERCOM_UPDATE_BACKUP_DIR (/var/backups/intercom).");
  } else if(args.some(arg=>!["--check","--rebuild"].includes(arg)) || new Set(args).size!==args.length) {
    console.error("Unknown arguments. Use npm run update:server -- --help.");process.exitCode=2;
  } else {
    try {await updateServer({check:args.includes("--check"),rebuild:args.includes("--rebuild")});}
    catch(error){console.error(`Intercom update failed: ${error.message}`);process.exitCode=1;}
  }
}
