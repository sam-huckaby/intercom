import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync } from "node:fs";
import { openDatabase, setting, setSetting } from "./database.js";
import { secret } from "./security.js";
import { createApp } from "./app.js";
import { Federation } from "./federation.js";
import { UpdateManager } from "./updates.js";

process.umask(0o077);
const dbPath = resolve(process.env.INTERCOM_DB ?? "data/gateway.sqlite");
const db = openDatabase(dbPath);
let setupToken = setting(db, "setup_token");
if (!setupToken) { setupToken = secret(); setSetting(db, "setup_token", setupToken); }
const host = process.env.INTERCOM_HOST ?? "127.0.0.1";
const port = Number(process.env.PORT ?? 3210);
const federation = new Federation(db,{ allowHttp:process.env.INTERCOM_ALLOW_LOCAL_HTTP === "true" });
const updates = new UpdateManager(db,{
  feedUrl:process.env.INTERCOM_RELEASE_FEED,
  publicKeyFile:process.env.INTERCOM_RELEASE_PUBLIC_KEY_FILE,
  updateDir:process.env.INTERCOM_UPDATE_DIR,
  allowHttp:process.env.INTERCOM_ALLOW_LOCAL_HTTP === "true",
});
const maintenance = () => !!process.env.INTERCOM_MAINTENANCE_FILE && existsSync(process.env.INTERCOM_MAINTENANCE_FILE);
const app = createApp(db, {
  setupToken,
  secureCookies: process.env.INTERCOM_SECURE_COOKIES === "true",
  publicOrigin: process.env.INTERCOM_PUBLIC_ORIGIN,
  webRoot: resolve(dirname(fileURLToPath(import.meta.url)), "../dist/web"),
  federation,updates,maintenance,
  exportDir:resolve(dirname(dbPath),"exports"),
  testMessenger:process.env.INTERCOM_TEST_MESSENGER==="true",
});
let federationStarted = false;
const server = app.listen(port, host, () => {
  console.log(`Intercom gateway listening on ${host}:${port}`);
  console.log(`Database: ${dbPath}`);
  if (!setting(db, "password_hash")) console.log(`First-time setup token: ${setupToken}`);
    if (host !== "127.0.0.1") console.log("LAN listener enabled. Plain HTTP trusts your LAN; administrator credentials and message contents are not confidential.");
  if (!maintenance()) { federation.start(); federationStarted = true; }
});
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.once(signal, () => {
    void federation.stop().then(() => server.close(() => { db.close(); process.exit(0); }));
  });
}
// Candidate releases stay isolated until the updater completes its health check.
const maintenanceTimer = setInterval(() => {
  if (!maintenance()) { clearInterval(maintenanceTimer); if (!federationStarted) { federation.start(); federationStarted = true; } }
},1000);
maintenanceTimer.unref();
