import { DatabaseSync } from "node:sqlite";
import { randomUUID } from "node:crypto";
import { chmodSync,mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { EventEmitter } from "node:events";

export function openDatabase(path:string) {
  if (path!==":memory:") mkdirSync(dirname(path),{ recursive:true,mode:0o700 });
  const db=new DatabaseSync(path);
  const version=db.prepare("PRAGMA user_version").get()!.user_version;
  if (version!==0 && version!==1) {
    db.close();throw new Error("Unsupported database schema; select a fresh database path");
  }
  if (version===1 && (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='settings'").get() ||
    !db.prepare("SELECT 1 FROM settings WHERE key='protocol' AND value='4'").get())) {
    db.close();throw new Error("This development database predates protocol 4; select a fresh database path. No migration is provided.");
  }
  if(version===0 && db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 1").get()) {
    db.close();throw new Error("Existing unrecognized database; select a fresh database path");
  }
  if(path!==":memory:") chmodSync(path,0o600);
  db.exec(`
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=FULL;
    PRAGMA foreign_keys=ON;
    PRAGMA busy_timeout=5000;
  `);
  if (version===0) db.exec(`
    BEGIN IMMEDIATE;
    CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,expires_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS invites(
      id TEXT PRIMARY KEY,token_hash TEXT UNIQUE NOT NULL,expires_at INTEGER NOT NULL,used_at INTEGER,
      scope TEXT NOT NULL CHECK(scope IN('device','phone','lan-test')),membership_id TEXT
    );
    CREATE TABLE enrollments(
      id TEXT PRIMARY KEY,invite_id TEXT NOT NULL REFERENCES invites(id),name TEXT NOT NULL,
      public_key TEXT NOT NULL,capabilities TEXT NOT NULL,relay_card TEXT,transcript_hash TEXT NOT NULL,
      code TEXT NOT NULL,expires_at INTEGER NOT NULL,approved_at INTEGER,device_id TEXT
    );
    CREATE TABLE IF NOT EXISTS devices(
      id TEXT PRIMARY KEY,name TEXT NOT NULL,public_key TEXT UNIQUE NOT NULL,capabilities TEXT NOT NULL,
      scope TEXT NOT NULL DEFAULT 'device',opened_receipts INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,last_seen_at INTEGER,revoked_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS permissions(
      source_id TEXT NOT NULL REFERENCES devices(id),destination_id TEXT NOT NULL REFERENCES devices(id),
      allowed INTEGER NOT NULL CHECK(allowed IN(0,1)),PRIMARY KEY(source_id,destination_id)
    );
    CREATE TABLE visibility(
      source_id TEXT NOT NULL REFERENCES devices(id),destination_id TEXT NOT NULL REFERENCES devices(id),
      visible INTEGER NOT NULL CHECK(visible IN(0,1)),PRIMARY KEY(source_id,destination_id)
    );
    CREATE TABLE outgoing_ids(source_id TEXT NOT NULL,id TEXT NOT NULL,content_hash TEXT NOT NULL,PRIMARY KEY(source_id,id));
    CREATE TABLE IF NOT EXISTS messages(
      seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL,source_id TEXT NOT NULL REFERENCES devices(id),
      destination_id TEXT NOT NULL,text TEXT NOT NULL,content_hash TEXT NOT NULL,
      media_type TEXT,media BLOB,media_hash TEXT,created_at INTEGER NOT NULL,delivered_at INTEGER,opened_at INTEGER,
      expires_at INTEGER NOT NULL,canceled_at INTEGER,purged_at INTEGER,position INTEGER NOT NULL DEFAULT 0,
      outcome TEXT NOT NULL DEFAULT 'accepted' CHECK(outcome IN('accepted','rejected')),
      UNIQUE(source_id,id)
    );
    CREATE INDEX IF NOT EXISTS messages_destination ON messages(destination_id,seq);
    CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,details TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS memberships(
      id TEXT PRIMARY KEY,origin TEXT UNIQUE NOT NULL,label TEXT NOT NULL,public_id TEXT NOT NULL,
      alias TEXT NOT NULL,identity TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS group_peers(
      id TEXT PRIMARY KEY,membership_id TEXT NOT NULL REFERENCES memberships(id),public_id TEXT NOT NULL,
      card TEXT NOT NULL,approved INTEGER NOT NULL DEFAULT 1,snapshot_version INTEGER NOT NULL DEFAULT -1,
      kind TEXT NOT NULL DEFAULT 'household',device_id TEXT REFERENCES devices(id),attachment_bytes INTEGER NOT NULL DEFAULT 2097152,
      UNIQUE(membership_id,public_id)
    );
    CREATE TABLE IF NOT EXISTS device_aliases(
      membership_id TEXT NOT NULL REFERENCES memberships(id),device_id TEXT NOT NULL REFERENCES devices(id),
      public_id TEXT NOT NULL,name TEXT NOT NULL,PRIMARY KEY(membership_id,device_id),UNIQUE(membership_id,public_id)
    );
    CREATE TABLE IF NOT EXISTS group_shares(
      peer_id TEXT NOT NULL REFERENCES group_peers(id),device_id TEXT NOT NULL REFERENCES devices(id),PRIMARY KEY(peer_id,device_id)
    );
    CREATE TABLE IF NOT EXISTS group_remote_devices(
      peer_id TEXT NOT NULL REFERENCES group_peers(id),id TEXT NOT NULL,name TEXT NOT NULL,capabilities TEXT NOT NULL,PRIMARY KEY(peer_id,id)
    );
    CREATE TABLE IF NOT EXISTS group_routes(
      peer_id TEXT NOT NULL REFERENCES group_peers(id),local_id TEXT NOT NULL REFERENCES devices(id),
      remote_id TEXT NOT NULL,send_allowed INTEGER NOT NULL,receive_allowed INTEGER NOT NULL,PRIMARY KEY(peer_id,local_id,remote_id)
    );
    CREATE TABLE IF NOT EXISTS group_peer_routes(
      peer_id TEXT NOT NULL REFERENCES group_peers(id),local_id TEXT NOT NULL,remote_id TEXT NOT NULL,
      send_allowed INTEGER NOT NULL,receive_allowed INTEGER NOT NULL,PRIMARY KEY(peer_id,local_id,remote_id)
    );
    CREATE TABLE IF NOT EXISTS group_invites(
      id TEXT PRIMARY KEY,membership_id TEXT NOT NULL REFERENCES memberships(id),secret_hash TEXT NOT NULL,
      expires_at INTEGER NOT NULL,used_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS network_messages(
      seq INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL,peer_id TEXT NOT NULL REFERENCES group_peers(id),
      direction TEXT NOT NULL CHECK(direction IN('in','out')),source_id TEXT NOT NULL,destination_id TEXT NOT NULL,
      text TEXT NOT NULL,content_hash TEXT NOT NULL,media_type TEXT,media BLOB,created_at INTEGER NOT NULL,
      remote_stored_at INTEGER,delivered_at INTEGER,opened_at INTEGER,expires_at INTEGER NOT NULL,
      canceled_at INTEGER,purged_at INTEGER,media_hash TEXT,position INTEGER NOT NULL DEFAULT 0,
      outcome TEXT NOT NULL CHECK(outcome IN('attempting','accepted','rejected','failed','unconfirmed')),UNIQUE(peer_id,direction,source_id,id)
    );
    CREATE INDEX IF NOT EXISTS network_messages_destination ON network_messages(direction,destination_id,seq);
    CREATE TABLE changes(seq INTEGER PRIMARY KEY AUTOINCREMENT,archive TEXT NOT NULL,message_seq INTEGER NOT NULL);
    CREATE INDEX changes_message ON changes(archive,message_seq,seq);
    CREATE TRIGGER local_created AFTER INSERT ON messages BEGIN
      INSERT INTO changes(archive,message_seq) VALUES ('local',NEW.seq);
      UPDATE messages SET position=last_insert_rowid() WHERE seq=NEW.seq;
      DELETE FROM changes WHERE seq<=(SELECT max(seq)-100000 FROM changes);
    END;
    CREATE TRIGGER local_changed AFTER UPDATE ON messages WHEN OLD.position>0 BEGIN
      INSERT INTO changes(archive,message_seq) VALUES ('local',NEW.seq);
      DELETE FROM changes WHERE seq<=(SELECT max(seq)-100000 FROM changes);
    END;
    CREATE TRIGGER remote_created AFTER INSERT ON network_messages BEGIN
      INSERT INTO changes(archive,message_seq) VALUES ('remote',NEW.seq);
      UPDATE network_messages SET position=last_insert_rowid() WHERE seq=NEW.seq;
      DELETE FROM changes WHERE seq<=(SELECT max(seq)-100000 FROM changes);
    END;
    CREATE TRIGGER remote_changed AFTER UPDATE ON network_messages WHEN OLD.position>0 BEGIN
      INSERT INTO changes(archive,message_seq) VALUES ('remote',NEW.seq);
      DELETE FROM changes WHERE seq<=(SELECT max(seq)-100000 FROM changes);
    END;
    INSERT INTO settings VALUES ('protocol','4');
    PRAGMA user_version=1;
    COMMIT;
  `);
  db.prepare("INSERT OR IGNORE INTO settings VALUES ('network_id',?)").run(randomUUID());
  return db;
}
export type DB=ReturnType<typeof openDatabase>;
const notifications=new WeakMap<DB,EventEmitter>();
function changesFor(db:DB) {
  let emitter=notifications.get(db);
  if(!emitter){emitter=new EventEmitter();emitter.setMaxListeners(256);notifications.set(db,emitter);}
  return emitter;
}
export function waitForChanges(db:DB,after:number,ms:number,signal?:AbortSignal) {
  return new Promise<void>(resolve=>{
    const emitter=changesFor(db);
    const done=()=>{clearTimeout(timer);emitter.off("changed",changed);signal?.removeEventListener("abort",done);resolve();};
    const changed=(seq:number)=>{if(seq>after)done();};
    const timer=setTimeout(done,ms);timer.unref();
    emitter.on("changed",changed);signal?.addEventListener("abort",done,{once:true});
    if(signal?.aborted || Number(db.prepare("SELECT coalesce(max(seq),0) AS n FROM changes").get()!.n)>after)done();
  });
}
export function setting(db:DB,key:string) {
  return (db.prepare("SELECT value FROM settings WHERE key=?").get(key) as {value:string}|undefined)?.value;
}
export function setSetting(db:DB,key:string,value:string) {
  db.prepare("INSERT INTO settings VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(key,value);
}
export function audit(db:DB,actor:string,action:string,details:unknown={}) {
  db.prepare("INSERT INTO audit(at,actor,action,details) VALUES (?,?,?,?)").run(Date.now(),actor,action,JSON.stringify(details));
}
export function transaction<T>(db:DB,fn:()=>T):T {
  const before=Number(db.prepare("SELECT coalesce(max(seq),0) AS n FROM changes").get()!.n);
  db.exec("BEGIN IMMEDIATE");
  let result:T;
  try { result=fn();db.exec("COMMIT"); }
  catch(error) { db.exec("ROLLBACK");throw error; }
  const after=Number(db.prepare("SELECT coalesce(max(seq),0) AS n FROM changes").get()!.n);
  if(after>before)changesFor(db).emit("changed",after);
  return result;
}
