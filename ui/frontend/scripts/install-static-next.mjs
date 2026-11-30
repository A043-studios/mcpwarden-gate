// Copies dist/ (with manifest.json) to ../src/mcpwarden_ui/static-next/. The first interface in static/ is not touched;
// replacing it, and generating the server's file allowlist from manifest.json, is phase P4.
// The target directory ignores itself (a .gitignore with "*"), so nothing of it is committed by accident.
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "..", "dist");
const TARGET = join(HERE, "..", "..", "src", "mcpwarden_ui", "static-next");

if (!existsSync(join(DIST, "manifest.json"))) {
  console.error("dist/manifest.json is missing: run `npm run build` first (build:install does).");
  process.exit(1);
}
const manifest = JSON.parse(readFileSync(join(DIST, "manifest.json"), "utf8"));
rmSync(TARGET, { recursive: true, force: true });
mkdirSync(TARGET, { recursive: true });
cpSync(DIST, TARGET, { recursive: true });
writeFileSync(join(TARGET, ".gitignore"), "*\n");
console.log(`installed ${manifest.files.length} files + manifest.json into ${TARGET}`);
