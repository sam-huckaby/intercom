import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,rmSync,writeFileSync,existsSync,realpathSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {execFileSync} from "node:child_process";
import {updateServer} from "../scripts/update-server.mjs";

function fixture(options={}) {
  const temp=realpathSync(mkdtempSync(join(tmpdir(),"intercom-server-update-")));
  const repo=join(temp,"checkout"),data=join(temp,"data"),backups=join(temp,"backups"),snapshot=join(backups,"snapshot");
  for(const dir of [join(repo,".git"),join(repo,"server/dist"),data,backups])mkdirSync(dir,{recursive:true});
  const calls=[],logs=[];
  let stopped=false,head="old",started=false;
  const lock=join(repo,".git/intercom-server-update.lock");
  const run=(command,args=[],settings={})=>{
    calls.push([command,...args]);
    const line=[command,...args].join(" ");
    if(options.fail && line.startsWith(options.fail))throw new Error("simulated failure");
    if(command==="git" && options.realGit)return execFileSync("git",args,{cwd:repo,encoding:"utf8",stdio:["ignore","pipe","pipe"]}).trim();
    if(command==="git") {
      if(args[0]==="rev-parse") {
        if(args[1]==="--show-toplevel")return repo;
        if(args[1]==="--git-common-dir")return ".git";
        if(args[1]==="HEAD")return head;
        if(args[1]==="FETCH_HEAD")return options.current ? "old" : "new";
      }
      if(args[0]==="status")return options.dirty ? " M server/src/main.ts" : "";
      if(args[0]==="branch")return options.branch ?? "main";
      if(args[0]==="config")return args.at(-1).endsWith(".remote") ? "origin" : "refs/heads/main";
      if(args[0]==="merge-base" && options.diverged)throw new Error("not ancestor");
      if(args[0]==="merge")head="new";
      return "";
    }
    if(command==="systemctl") {
      const property=args[2].slice("--property=".length);
      if(property==="ActiveState")return stopped ? "inactive" : options.inactive ? "inactive" : "active";
      if(property==="WorkingDirectory")return options.wrongCheckout ? temp : join(repo,"server");
      if(property==="MainPID")return stopped ? "0" : "123";
    }
    if(command==="sudo") {
      if(args[1]?.endsWith("/prune-server-backups.mjs") && options.retentionFailure)throw new Error("simulated cleanup failure");
      if(args[0]==="cat") {
        if(args[1].endsWith("/cmdline"))return options.managed ? "/usr/bin/node\0dist/update-agent.js\0" : "/usr/bin/node\0"+join(repo,"server/dist/main.js")+"\0";
        if(args[1].endsWith("/environ"))return `INTERCOM_DB=${options.wrongDatabase ? "/other/gateway.sqlite" : join(data,"gateway.sqlite")}\0PORT=3210\0INTERCOM_HOST=127.0.0.1\0SECRET=must-never-appear\0`;
      }
      if(args[0]==="realpath")return args.at(-1)===backups ? (options.backupSymlink ? data : backups) : args.at(-1);
      if(args[0]==="du")return "1024 data";
      if(args[0]==="df")return `Filesystem 1024-blocks Used Available Capacity Mounted on\nfixture 10000000 1 ${options.noSpace ? 1 : 9999999} 1% /`;
      if(args[0]==="mktemp")return snapshot;
      if(args[0]==="systemctl") {
        if(args[1]==="stop")stopped=true;
        if(args[1]==="start"){stopped=false;started=true;}
      }
      if(args[0]==="tee")assert.ok(options.realGit || settings.input.includes('"oldCommit": "old"'));
      return "";
    }
    if(command==="du")return "2048 runtime";
    return "";
  };
  let probes=0;
  return {
    repo,data,backups,snapshot,lock,calls,logs,
    get stopped(){return stopped;},get head(){return head;},
    run:extra=>updateServer({
      repo,platform:"linux",nodeVersion:"24.14.0",uid:1000,
      env:{INTERCOM_UPDATE_DATA_DIR:data,INTERCOM_UPDATE_BACKUP_DIR:backups},
      run,health:async url=>{
        assert.equal(url,"http://127.0.0.1:3210/api/health");probes++;
        if(options.badHealth && started)throw new Error("not healthy");
        if(options.badInitialHealth && probes===1)throw new Error("not healthy");
      },sleep:async()=>{},log:line=>logs.push(line),...extra,
    }),
    cleanup:()=>rmSync(temp,{recursive:true,force:true}),
  };
}

test("server update snapshots before a pinned fast-forward, builds unprivileged and checks health",async()=>{
  const f=fixture();
  try {
    await f.run();
    const commands=f.calls.map(c=>c.join(" "));
    const stop=commands.indexOf("sudo systemctl stop intercom.service");
    const dataBackup=commands.findIndex(c=>c.includes("tar --create") && c.includes("data.tar"));
    const runtimeBackup=commands.findIndex(c=>c.includes("tar --create") && c.includes("runtime.tar"));
    const merge=commands.indexOf("git merge --ff-only new");
    const install=commands.indexOf("npm ci --include=dev");
    const build=commands.indexOf("npm run build");
    const start=commands.indexOf("sudo systemctl start intercom.service");
    assert.ok(stop<dataBackup && dataBackup<runtimeBackup && runtimeBackup<merge && merge<install && install<build && build<start);
    assert.equal(f.head,"new");assert.equal(f.stopped,false);
    assert.equal(existsSync(f.lock),false);
    assert.ok(f.logs.some(l=>l.includes("Updated successfully")));
    assert.ok(!f.logs.join("\n").includes("must-never-appear"));
    assert.ok(!commands.some(c=>/git (reset|checkout)|sudo npm|systemctl restart/.test(c)));
    const prune=commands.findIndex(c=>c.includes("/prune-server-backups.mjs"));
    assert.ok(prune>start);
  }finally{f.cleanup();}
});

for(const [description,options] of [
  ["dirty checkout",{dirty:true}],["wrong branch",{branch:"work"}],["diverged history",{diverged:true}],
  ["wrong service checkout",{wrongCheckout:true}],["inactive service",{inactive:true}],
  ["wrong database location",{wrongDatabase:true}],["managed updater",{managed:true}],
  ["backup symlink into data",{backupSymlink:true}],["insufficient disk space",{noSpace:true}],
  ["failing existing health",{badInitialHealth:true}],["fetch failure",{fail:"git fetch"}],
]) {
  test(`preflight refuses ${description} without stopping the service`,async()=>{
    const f=fixture(options);
    try {
      await assert.rejects(()=>f.run());
      assert.ok(!f.calls.some(c=>c[0]==="sudo" && c[1]==="systemctl"));
      assert.equal(f.head,"old");assert.equal(existsSync(f.lock),false);
    }finally{f.cleanup();}
  });
}

test("already up-to-date does not request sudo or stop/rebuild",async()=>{
  const f=fixture({current:true});
  try {
    await f.run();
    assert.ok(!f.calls.some(c=>["sudo","systemctl","npm"].includes(c[0])));
    assert.ok(f.logs.some(l=>l.includes("Already current")));
  }finally{f.cleanup();}
});

test("explicit rebuild backs up, builds and restarts an already-current checkout",async()=>{
  const f=fixture({current:true});
  try {
    await f.run({rebuild:true});
    assert.ok(f.calls.some(c=>c.join(" ")==="sudo systemctl stop intercom.service"));
    assert.ok(f.calls.some(c=>c.join(" ")==="npm run build"));
    assert.ok(f.calls.some(c=>c.join(" ")==="sudo systemctl start intercom.service"));
    assert.equal(f.stopped,false);
  }finally{f.cleanup();}
});

test("check performs preflight only, without a snapshot, checkout mutation or service stop",async()=>{
  const f=fixture();
  try {
    await f.run({check:true});
    assert.ok(!f.calls.some(c=>c[0]==="npm" || c[0]==="git" && c[1]==="merge" ||
      c[0]==="sudo" && ["systemctl","tar","mktemp"].includes(c[1])));
    assert.equal(f.head,"old");
  }finally{f.cleanup();}
});

test("backup failure restarts the untouched runtime and never merges or installs",async()=>{
  const f=fixture({fail:"sudo tar --create"});
  try {
    await assert.rejects(()=>f.run(),/simulated failure/);
    assert.equal(f.stopped,false);assert.equal(f.head,"old");
    assert.ok(f.calls.some(c=>c.join(" ")==="sudo systemctl start intercom.service"));
    assert.ok(!f.calls.some(c=>c[0]==="npm" || c[0]==="git" && c[1]==="merge"));
    assert.ok(f.logs.some(l=>l.includes("INCOMPLETE")));
  }finally{f.cleanup();}
});

for(const fail of ["git merge --ff-only","npm ci","npm run build","sudo systemctl start"]) {
  test(`${fail} failure leaves candidate stopped and reports recovery snapshot`,async()=>{
    const f=fixture({fail});
    try {
      await assert.rejects(()=>f.run());
      assert.equal(f.stopped,true);
      assert.ok(f.logs.some(l=>l.includes(f.snapshot)));
      assert.ok(!f.logs.some(l=>l.includes("Updated successfully")));
      assert.equal(existsSync(f.lock),false);
    }finally{f.cleanup();}
  });
}

test("failed post-start health stops the candidate without resetting git or restoring data",async()=>{
  const f=fixture({badHealth:true});
  try {
    await assert.rejects(()=>f.run(),/did not become healthy/);
    assert.equal(f.stopped,true);assert.equal(f.head,"new");
    assert.equal(f.calls.filter(c=>c.join(" ")==="sudo systemctl stop intercom.service").length,2);
    assert.ok(!f.calls.some(c=>c.some(arg=>arg.endsWith("/prune-server-backups.mjs"))));
  }finally{f.cleanup();}
});

test("retention failure warns without stopping the healthy gateway",async()=>{
  const f=fixture({retentionFailure:true});
  try {
    await f.run();
    assert.equal(f.stopped,false);
    assert.ok(f.logs.some(line=>line.includes("WARNING") && line.includes("backup cleanup failed")));
    assert.ok(f.logs.some(line=>line.includes("Updated successfully")));
    assert.equal(f.calls.filter(c=>c.join(" ")==="sudo systemctl stop intercom.service").length,1);
  }finally{f.cleanup();}
});

test("an existing lock is retained and no update commands are performed",async()=>{
  const f=fixture();
  try {
    writeFileSync(f.lock,"another-updater");
    await assert.rejects(()=>f.run(),/Cannot acquire update lock/);
    assert.equal(existsSync(f.lock),true);
    assert.ok(!f.calls.some(c=>c[1]==="fetch"));
  }finally{f.cleanup();}
});

test("wrong platform, root invocation and unsupported Node are rejected",async()=>{
  const f=fixture();
  try {
    await assert.rejects(()=>f.run({platform:"darwin"}),/Linux/);
    await assert.rejects(()=>f.run({uid:0}),/not sudo npm/);
    await assert.rejects(()=>f.run({nodeVersion:"25.0.0"}),/Node 24/);
    assert.equal(f.calls.length,0);
  }finally{f.cleanup();}
});

test("overlapping backup directories are rejected before service changes",async()=>{
  const f=fixture();
  try {
    await assert.rejects(()=>f.run({env:{INTERCOM_UPDATE_DATA_DIR:f.data,INTERCOM_UPDATE_BACKUP_DIR:join(f.data,"backups")}}),/separate/);
    assert.equal(f.calls.length,0);
  }finally{f.cleanup();}
});

test("real local Git remote is fetched and fast-forwarded to the pinned commit",async()=>{
  const f=fixture({realGit:true});
  const git=(cwd,...args)=>execFileSync("git",args,{cwd,encoding:"utf8",stdio:["ignore","pipe","pipe"]}).trim();
  try {
    const remote=join(f.backups,"upstream.git"),publisher=join(f.backups,"publisher");
    git(f.repo,"init","--initial-branch=main");
    git(f.repo,"config","user.name","Updater test");git(f.repo,"config","user.email","updater@example.test");
    writeFileSync(join(f.repo,"README.md"),"old");
    git(f.repo,"add","README.md");git(f.repo,"commit","-m","initial");
    git(f.repo,"init","--bare","--initial-branch=main",remote);
    git(f.repo,"remote","add","origin",remote);git(f.repo,"push","-u","origin","main");
    git(f.repo,"clone",remote,publisher);
    git(publisher,"config","user.name","Updater test");git(publisher,"config","user.email","updater@example.test");
    writeFileSync(join(publisher,"README.md"),"new");
    git(publisher,"add","README.md");git(publisher,"commit","-m","update");
    const candidate=git(publisher,"rev-parse","HEAD");
    git(publisher,"push","origin","main");
    await f.run();
    assert.equal(git(f.repo,"rev-parse","HEAD"),candidate);
    assert.equal(git(f.repo,"status","--porcelain"),"");
    assert.equal(f.stopped,false);
  }finally{f.cleanup();}
});
