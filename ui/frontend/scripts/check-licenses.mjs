// License check of every package in package-lock.json (direct and transitive). Exit 1 on a violation.
// Also checks the supply-chain rules of the lockfile: every package has an integrity hash and comes from the
// npm registry, and package.json pins exact versions (no ^ or ~).
import { ALLOWED, collect, exceptionFor, judge, readPkg } from "./lib/licenses.mjs";

const { rows } = collect();
const problems = [];

for (const row of rows) {
  const why = judge(row);
  if (why) problems.push(`${row.name}@${row.version}: ${why}`);
  if (row.resolved === undefined) continue; // not installed on any platform (optional); nothing was fetched
  if (!row.integrity) problems.push(`${row.name}@${row.version}: no integrity hash in the lockfile`);
  if (!/^https:\/\/registry\.npmjs\.org\//.test(row.resolved)) problems.push(`${row.name}@${row.version}: not from registry.npmjs.org (${row.resolved})`);
}

const pkg = readPkg();
for (const group of ["dependencies", "devDependencies"]) {
  for (const [n, v] of Object.entries(pkg[group] ?? {})) {
    if (!/^\d+\.\d+\.\d+$/.test(v)) problems.push(`package.json ${group}.${n}: "${v}" is not an exact version`);
  }
}
if (pkg.optionalDependencies || pkg.peerDependencies) problems.push("package.json: optionalDependencies/peerDependencies are not used here");

const exceptions = rows.filter((r) => exceptionFor(r));
console.log(`checked ${rows.length} packages; allowlist: ${[...ALLOWED].join(", ")} (+ OFL-1.1 for @fontsource-*)`);
if (exceptions.length) console.log(`development-only exceptions (not shipped): ${exceptions.map((r) => `${r.name} ${r.license}`).join(", ")}`);
if (problems.length) {
  console.error(`\nLICENSE/SUPPLY-CHAIN VIOLATIONS (${problems.length}):`);
  for (const p of problems) console.error(`  - ${p}`);
  process.exit(1);
}
console.log("licenses: ok");
