import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,readdirSync,existsSync,symlinkSync,realpathSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {pruneBackups} from "../scripts/prune-server-backups.mjs";

function fixture() {
  const root=realpathSync(mkdtempSync(join(tmpdir(),"intercom-retention-")));
  const repo="/opt/intercom",data="/var/lib/intercom";
  function snapshot(day,extra={}) {
    const date=`2026-12-${String(day).padStart(2,"0")}T12:00:00.000Z`;
    const path=join(root,`update-${date.replace(/[:.]/g,"-")}-Abc123`);
    mkdirSync(path);
    writeFileSync(join(path,"data.tar"),"fixture data");
    writeFileSync(join(path,"runtime.tar"),"fixture runtime");
    writeFileSync(join(path,"release.json"),JSON.stringify({
      repo,data,unit:"intercom.service",oldCommit:"a".repeat(40),target:"b".repeat(40),createdAt:date,...extra,
    }));
    return path;
  }
  return {root,repo,data,snapshot,prune:current=>pruneBackups(root,current,repo,data),
    close:()=>rmSync(root,{recursive:true,force:true})};
}

test("retention keeps exactly the current and two newest prior completed snapshots",()=>{
  const f=fixture();
  try {
    const snapshots=[1,2,3,4,5,6].map(day=>f.snapshot(day));
    assert.equal(f.prune(snapshots[5]).length,3);
    assert.deepEqual(snapshots.map(existsSync),[false,false,false,true,true,true]);
    assert.deepEqual(f.prune(snapshots[5]),[]);
  }finally{f.close();}
});

test("retention never deletes the current snapshot even if its clock is older",()=>{
  const f=fixture();
  try {
    const current=f.snapshot(1),second=f.snapshot(2),third=f.snapshot(3),fourth=f.snapshot(4);
    f.prune(current);
    assert.ok(existsSync(current));assert.ok(!existsSync(second));
    assert.ok(existsSync(third));assert.ok(existsSync(fourth));
  }finally{f.close();}
});

test("manual, incomplete, malformed, foreign and symlink backups are preserved",()=>{
  const f=fixture();
  try {
    const old=f.snapshot(1),foreign=f.snapshot(2,{repo:"/other/checkout"});
    const incomplete=f.snapshot(3),malformed=f.snapshot(4),extra=f.snapshot(5),symlinkFile=f.snapshot(6);
    rmSync(join(incomplete,"release.json"));
    writeFileSync(join(malformed,"release.json"),"not JSON");
    writeFileSync(join(extra,"my-notes.txt"),"keep me");
    rmSync(join(symlinkFile,"data.tar"));symlinkSync(join(extra,"data.tar"),join(symlinkFile,"data.tar"));
    const manual=join(f.root,"manual-backup");mkdirSync(manual);
    const link=join(f.root,"update-2026-12-07T12-00-00-000Z-Abc123");symlinkSync(manual,link);
    const current=f.snapshot(10);f.snapshot(9);f.snapshot(8);
    f.prune(current);
    assert.ok(!existsSync(old));
    for(const path of [foreign,incomplete,malformed,extra,symlinkFile,manual,link])assert.ok(existsSync(path));
  }finally{f.close();}
});

test("invalid or missing current snapshot prevents every deletion",()=>{
  const f=fixture();
  try {
    for(const day of [1,2,3,4])f.snapshot(day);
    const before=readdirSync(f.root);
    assert.throws(()=>f.prune(join(f.root,"missing")),/not recognized/);
    assert.deepEqual(readdirSync(f.root),before);
    assert.throws(()=>f.prune("/outside/current"),/directly within/);
    assert.deepEqual(readdirSync(f.root),before);
  }finally{f.close();}
});
