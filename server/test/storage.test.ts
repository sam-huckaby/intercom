import {test} from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {randomUUID} from "node:crypto";
import request from "supertest";
import {household,device,headers} from "./helpers.js";
import {openDatabase} from "../src/database.js";

test("private backups preserve originals; retention prunes expired content, protects pending deliveries and keeps tombstones",async()=>{
  const root=await mkdtemp(join(tmpdir(),"intercom-v4-storage-"));
  const h=await household(":memory:",false,root);
  try {
    const a=await device(h),b=await device(h),oldId=randomUUID(),pendingId=randomUUID();
    const body={id:oldId,destination:{deviceId:b.id},text:"Retained original"};
    await a.rpc("message.send",body);
    await a.rpc("message.send",{...body,id:pendingId});
    h.db.prepare("UPDATE messages SET created_at=?,expires_at=? WHERE id=?").run(Date.now()-3*86400000,Date.now()-1,oldId);
    h.db.prepare("UPDATE messages SET created_at=? WHERE id=?").run(Date.now()-3*86400000,pendingId);
    await request(h.app).post("/api/admin/storage/backup").set(headers).send({}).expect(401);
    const backup=(await h.admin.post("/api/admin/storage/backup").set(headers).send({}).expect(201)).body;
    const snapshot=openDatabase(join(root,backup.id+".sqlite"));
    assert.equal(snapshot.prepare("SELECT text FROM messages WHERE id=?").get(oldId)!.text,"Retained original");
    snapshot.close();
    await h.admin.put("/api/admin/storage/retention").set(headers).send({days:1}).expect(200);
    const result=await h.admin.post("/api/admin/storage/prune").set(headers).send({confirm:true}).expect(200);
    assert.equal(result.body.local,1);
    assert.equal(h.db.prepare("SELECT text FROM messages WHERE id=?").get(oldId)!.text,"");
    assert.equal(h.db.prepare("SELECT text FROM messages WHERE id=?").get(pendingId)!.text,"Retained original");
    assert.equal((await a.rpc("message.send",body)).duplicate,true);
    assert.equal((await b.rpc("inbox.list")).items.length,1);
  }finally{await h.close();await rm(root,{recursive:true,force:true});}
});
