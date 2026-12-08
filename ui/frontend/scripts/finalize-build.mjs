// After `vite build`: checks that dist/ can run under the strict CSP and writes dist/manifest.json.
//   default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self';
//   connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
// manifest.json lists every file of dist (path, content type, size, sha256): the server's allowlist of static
// files is generated from it (phase P4). The build is deterministic: names carry a content hash, the manifest is
// sorted, there are no dates.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const DIST = join(dirname(fileURLToPath(import.meta.url)), "..", "dist");
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".webp": "image/webp",
  ".png": "image/png",
  ".ico": "image/x-icon",
};
// strings that exist only in the development fixtures (src/mock): they must not be in the production bundle
const MOCK_MARKERS = ["MWG_MOCK_FIXTURE_SENTINEL", "onerror=alert(1)", "createMockTransport"];
const problems = [];

rmSync(join(DIST, "vite-manifest.json"), { force: true });
rmSync(join(DIST, "manifest.json"), { force: true });
rmSync(join(DIST, "brand", "README.md"), { force: true }); // provenance note, not served

function walk(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
}
const files = walk(DIST).sort();

for (const f of files) {
  const rel = relative(DIST, f).split(sep).join("/");
  const ext = rel.slice(rel.lastIndexOf("."));
  if (!(ext in TYPES)) { problems.push(`${rel}: file type ${ext} has no fixed content type`); continue; }
  const text = [".woff2", ".webp", ".png", ".ico"].includes(ext) ? "" : readFileSync(f, "utf8");
  if (ext === ".html") {
    const scripts = [...text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    for (const [, attrs, body] of scripts) {
      if (!/\bsrc="\/[^"]+"/.test(attrs)) problems.push(`${rel}: <script> without src (inline script)`);
      if (body.trim() !== "") problems.push(`${rel}: <script> with a body`);
    }
    if (/<style\b/i.test(text)) problems.push(`${rel}: <style> element`);
    if (/\sstyle\s*=/i.test(text)) problems.push(`${rel}: style attribute`);
    if (/\son[a-z]+\s*=/i.test(text)) problems.push(`${rel}: event-handler attribute`);
    if (/data:/i.test(text)) problems.push(`${rel}: data: URL`);
    if (/https?:\/\//i.test(text)) problems.push(`${rel}: absolute http(s) URL (no external resources)`);
  }
  if (ext === ".css") {
    for (const m of text.matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g)) {
      const u = m[1] ?? "";
      if (u.startsWith("data:")) problems.push(`${rel}: data: URL in CSS (${u.slice(0, 30)}...)`);
      else if (/^(https?:)?\/\//.test(u)) problems.push(`${rel}: external URL in CSS`);
    }
    if (/@import\s+(url\()?["']?https?:/i.test(text)) problems.push(`${rel}: external @import`);
  }
  if (ext === ".js") {
    for (const mark of MOCK_MARKERS) if (text.includes(mark)) problems.push(`${rel}: development fixture marker "${mark}" in the production bundle`);
    if (/\bnew Function\(|\beval\(/.test(text)) problems.push(`${rel}: eval or new Function in the bundle (CSP forbids it)`);
    if (/sourceMappingURL/.test(text)) problems.push(`${rel}: source map reference`);
  }
}

if (problems.length) {
  console.error("BUILD CHECK FAILED:");
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}

const entries = files.map((f) => {
  const rel = relative(DIST, f).split(sep).join("/");
  const buf = readFileSync(f);
  return { path: rel, content_type: TYPES[rel.slice(rel.lastIndexOf("."))], size: statSync(f).size, sha256: createHash("sha256").update(buf).digest("hex") };
});
const manifest = { manifest_version: 1, entry: "index.html", files: entries };
writeFileSync(join(DIST, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`);
const total = entries.reduce((n, e) => n + e.size, 0);
console.log(`dist: ${entries.length} files, ${(total / 1024).toFixed(1)} KiB; CSP checks passed; manifest.json written`);
for (const e of entries.filter((x) => /\.(js|css)$/.test(x.path))) console.log(`  ${e.path}  ${(e.size / 1024).toFixed(1)} KiB`);
