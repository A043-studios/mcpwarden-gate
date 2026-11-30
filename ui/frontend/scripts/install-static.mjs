// Copies dist/ (with manifest.json) to ../src/mcpwarden_ui/static/, the checked-in build that the Python package serves.
// The directory is replaced as a whole (so a file that is no longer part of the build disappears); the server serves
// only what manifest.json lists and checks every file against its size and sha256 at the start.
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "..", "dist");
const TARGET = join(HERE, "..", "..", "src", "mcpwarden_ui", "static");

if (!existsSync(join(DIST, "manifest.json"))) {
  console.error("dist/manifest.json is missing: run `npm run build` first (build:install does).");
  process.exit(1);
}
const manifest = JSON.parse(readFileSync(join(DIST, "manifest.json"), "utf8"));
rmSync(TARGET, { recursive: true, force: true });
mkdirSync(TARGET, { recursive: true });
cpSync(DIST, TARGET, { recursive: true });
console.log(`installed ${manifest.files.length} files + manifest.json into ${TARGET}`);
