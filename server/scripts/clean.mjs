import { rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
// Only this package's generated output. Never touch data, archives or release state.
await rm(fileURLToPath(new URL("../dist",import.meta.url)),{ recursive:true,force:true });
