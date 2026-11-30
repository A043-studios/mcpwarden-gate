// What the page may say about the hash chain. A model that lacks the fields is "unknown", never "ok"
// (port of bannerState/bannerNotes, first interface logic.js).
import type { Model } from "./types";

export type ChainState = "ok" | "warn" | "broken" | "unknown";

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

export interface ChainNote {
  key: string;
  count?: number;
}

/** Facts that make "ok" weaker. Texts live in i18n/de.ts under the key. */
export function chainNotes(model: Model): ChainNote[] {
  const chain = model.chain;
  const sum = model.summary;
  const notes: ChainNote[] = [];
  if (Array.isArray(chain.policy_hashes) && chain.policy_hashes.length > 1) notes.push({ key: "policyVersions", count: chain.policy_hashes.length });
  if (chain.has_v1) notes.push({ key: "noChainV1" });
  if (sum.unvouched_rows) notes.push({ key: "unvouched", count: sum.unvouched_rows });
  if (chain.loading) notes.push({ key: "loading" });
  if (chain.stale_model) notes.push({ key: "staleModel" });
  if (chain.live_check === "partial") notes.push({ key: "livePartial" });
  if (chain.reset_count) notes.push({ key: "resets", count: chain.reset_count });
  const cut = isObj(sum.truncated) ? Object.values(sum.truncated).some((v) => typeof v === "number" && v > 0) : false;
  if (cut) notes.push({ key: "truncated" });
  return notes;
}

export function chainState(model: Model | null): ChainState {
  if (!model || !isObj(model.chain) || typeof model.chain.ok !== "boolean" || !Array.isArray(model.chain.ordered)) return "unknown";
  const items = model.chain.ordered.filter(isObj);
  const problems = items.filter((f) => f.severity === "problem" && f.code !== "unparsable_line");
  if (problems.length || model.chain.ok === false) return "broken";
  const warnings = items.filter((f) => f.severity === "warning");
  if (warnings.length || chainNotes(model).length) return "warn";
  return "ok";
}

export function logRewritten(model: Model | null): boolean {
  return !!model && model.chain.ordered.some((f) => f.code === "log_rewritten");
}
