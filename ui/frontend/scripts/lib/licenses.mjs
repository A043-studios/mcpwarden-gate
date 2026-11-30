// Reads package-lock.json (the lockfile is the single source: versions, integrity, dev flag) and, where the
// lockfile has no license field, the installed package.json. Platform binaries that npm does not install on this
// machine carry no license in the lockfile: they inherit the license of the package that lists them as an
// optional dependency (esbuild, rollup, @tailwindcss/oxide, lightningcss: verified with `npm view`, 2026-11-30).
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");

/** Allowlist (docs/SPEC-ui2.md D1/D4). OFL only for the font packages. */
export const ALLOWED = new Set(["MIT", "ISC", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "0BSD"]);
export const FONT_ALLOWED = new Set(["OFL-1.1"]);

/**
 * Exceptions: build-time tools that are NOT part of the shipped files (dev: true in the lockfile is required).
 * Each needs the exact license it was reviewed with; a different license (or a package that became a production
 * dependency) is a violation again.
 */
export const DEV_EXCEPTIONS = [
  { match: /^lightningcss(-.+)?$/, license: "MPL-2.0", reason: "CSS transformer used by Tailwind at build time (and its platform binaries); unmodified, nothing of it is in the output" },
  { match: /^argparse$/, license: "Python-2.0", reason: "dependency of eslint's config loader (js-yaml); development only" },
  { match: /^caniuse-lite$/, license: "CC-BY-4.0", reason: "browser-support data read by the build; development only" },
  { match: /^graceful-fs$/, license: "BlueOak-1.0.0", reason: "permissive license (Blue Oak Council); development only" },
];

export function exceptionFor(row) {
  return DEV_EXCEPTIONS.find((e) => e.match.test(row.name) && e.license === row.license) ?? null;
}

export function readLock() {
  return JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
}

export function readPkg() {
  return JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
}

function nameOf(path) {
  const i = path.lastIndexOf("node_modules/");
  return path.slice(i + "node_modules/".length);
}

function licenseOfManifest(m) {
  if (!m) return undefined;
  if (typeof m.license === "string") return m.license;
  if (m.license && typeof m.license.type === "string") return m.license.type;
  if (Array.isArray(m.licenses)) return m.licenses.map((l) => l.type).join(" OR ");
  return undefined;
}

/** All packages of the lockfile: {name, version, license, dev, optional, resolved, integrity, direct}. */
export function collect() {
  const lock = readLock();
  const pkg = readPkg();
  const direct = new Map();
  for (const [n, v] of Object.entries(pkg.dependencies ?? {})) direct.set(n, { range: v, kind: "dependency" });
  for (const [n, v] of Object.entries(pkg.devDependencies ?? {})) direct.set(n, { range: v, kind: "devDependency" });

  // Platform binaries (listed as optionalDependencies of another package) are installed only on the machine they
  // fit. Their license is therefore NEVER read from the installed package.json: it is inherited from the parent
  // below, so the result is the same on every machine (macOS and the Linux runner of the CI).
  const platformNames = new Set();
  for (const v of Object.values(lock.packages ?? {})) for (const c of Object.keys(v.optionalDependencies ?? {})) platformNames.add(c);

  const rows = [];
  const byName = new Map();
  for (const [path, v] of Object.entries(lock.packages ?? {})) {
    if (path === "") continue;
    const name = v.name ?? nameOf(path);
    let license = typeof v.license === "string" ? v.license : undefined;
    if (!license && !platformNames.has(name)) {
      const file = join(ROOT, path, "package.json");
      if (existsSync(file)) license = licenseOfManifest(JSON.parse(readFileSync(file, "utf8")));
    }
    const row = { name, version: v.version, license, dev: v.dev === true, optional: v.optional === true, resolved: v.resolved, integrity: v.integrity, direct: path === `node_modules/${name}` ? (direct.get(name) ?? null) : null, inherited: false };
    rows.push(row);
    byName.set(name, row);
  }
  // platform binaries without license data: inherit from the package that lists them as an optional dependency
  for (const [path, v] of Object.entries(lock.packages ?? {})) {
    if (path === "" || !v.optionalDependencies) continue;
    const parent = byName.get(v.name ?? nameOf(path));
    for (const child of Object.keys(v.optionalDependencies)) {
      const row = byName.get(child);
      if (row && !row.license && parent?.license) { row.license = parent.license; row.inherited = true; }
    }
  }
  rows.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.version < b.version ? -1 : 1));
  return { rows, direct };
}

// ---- SPDX expressions: "MIT", "MIT AND ISC", "(MIT OR Apache-2.0)"
function parseExpr(text) {
  const tokens = text.replace(/\(/g, " ( ").replace(/\)/g, " ) ").trim().split(/\s+/);
  let i = 0;
  const parseOr = () => {
    let node = parseAnd();
    while (tokens[i] === "OR") { i += 1; node = { or: [node, parseAnd()] }; }
    return node;
  };
  const parseAnd = () => {
    let node = parseAtom();
    while (tokens[i] === "AND") { i += 1; node = { and: [node, parseAtom()] }; }
    return node;
  };
  const parseAtom = () => {
    const t = tokens[i];
    i += 1;
    if (t === "(") { const n = parseOr(); i += 1; return n; }
    return { id: t };
  };
  const tree = parseOr();
  if (i < tokens.length) throw new Error(`bad license expression: ${text}`);
  return tree;
}

function ok(node, isAllowed) {
  if (node.id !== undefined) return isAllowed(node.id);
  if (node.or) return node.or.some((n) => ok(n, isAllowed));
  return node.and.every((n) => ok(n, isAllowed));
}

/** null when fine, else a reason. */
export function judge(row) {
  const isFont = row.name.startsWith("@fontsource");
  const allow = (id) => ALLOWED.has(id) || (isFont && FONT_ALLOWED.has(id));
  if (!row.license) return "no license information";
  let good = false;
  try { good = ok(parseExpr(row.license), allow); } catch { return `unreadable license expression "${row.license}"`; }
  if (good) return null;
  const ex = exceptionFor(row);
  if (ex) {
    if (!row.dev) return `${row.license} is allowed only for development tools, but ${row.name} is a production dependency`;
    return null;
  }
  return `license ${row.license} is not on the allowlist`;
}
