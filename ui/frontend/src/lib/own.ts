// Every table that is indexed with a string from the log goes through own(): a log can name an event "constructor",
// "toString" or "__proto__", and a plain table[key] would answer with something from the prototype chain.
export function own<T>(table: Readonly<Record<string, T>>, key: unknown): T | undefined {
  return typeof key === "string" && Object.hasOwn(table, key) ? table[key] : undefined;
}

function canon(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canon);
  if (v !== null && typeof v === "object") {
    const o: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const k of Object.keys(v).sort()) o[k] = canon((v as Record<string, unknown>)[k]);
    return o;
  }
  return v;
}

/** A string that is the same for the same content, whatever the order of the keys: a view compares it with the last one
 * and changes its state only when something changed (so a page that is refreshed every second keeps focus and scroll). */
export function stableSig(value: unknown): string {
  return JSON.stringify(canon(value)) ?? "undefined";
}
