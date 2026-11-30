// "#t=<token>" (long-lived, from the terminal) or "#c=<one-time code>" (from the browser starter), alone or among
// other &-separated parts. A token wins over a code. Anything else is null. (Port of parseCredential, logic.js.)
export type Credential = { kind: "t" | "c"; value: string };

export function parseCredential(hash: string): Credential | null {
  if (typeof hash !== "string") return null;
  const body = hash.startsWith("#") ? hash.slice(1) : hash;
  let code: Credential | null = null;
  for (const part of body.split("&")) {
    const m = /^(t|c)=([A-Za-z0-9_-]+)$/.exec(part);
    if (!m) continue;
    const kind = m[1];
    const value = m[2] ?? "";
    if (kind === "t" && value.length >= 16 && value.length <= 128) return { kind: "t", value };
    if (kind === "c" && value.length >= 16 && value.length <= 64 && code === null) code = { kind: "c", value };
  }
  return code;
}

export const TOKEN_SHAPE = /^[A-Za-z0-9_-]{16,128}$/;
