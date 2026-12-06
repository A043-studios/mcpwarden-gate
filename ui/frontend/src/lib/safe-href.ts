// The only way a link target is made from data: a "#..." built from checked parts (ESLint rejects any other
// dynamic href/src). Nothing from the log becomes a URL.
const SID = /^(?:[0-9a-f]{16}|n1)$/;
// the anchors of the model: s-<sid>, s-<sid>-<seq>, s-<sid>-<seq>-<n>, s-<sid>-i<index>
const ANCHOR = /^s-(?:[0-9a-f]{16}|n1)(?:-(?:i?[0-9]{1,10})(?:-[0-9]{1,6})?)?$/;

export function validSid(sid: unknown): sid is string {
  return typeof sid === "string" && SID.test(sid);
}
export function validAnchor(a: unknown): a is string {
  return typeof a === "string" && ANCHOR.test(a);
}
export function sessionHref(sid: unknown): string | undefined {
  return validSid(sid) ? `#/session/${sid}` : undefined;
}
export function anchorHref(anchor: unknown): string | undefined {
  return validAnchor(anchor) ? `#${anchor}` : undefined;
}

export const ROUTES = ["overview", "live", "sessions", "blocks", "egress", "approvals", "inbox", "quarantine", "policy", "policy-editor", "servers", "clients", "compliance", "settings", "health", "about", "setup", "service", "playground", "policy-dryrun", "cost", "templates", "pii", "replay", "marketplace", "siem", "policy-ai"] as const;
export type RouteId = (typeof ROUTES)[number];
export type Route = { id: RouteId } | { id: "session"; sid: string; anchor?: string } | { id: "server"; name: string };

const ROUTE_HASH: Record<RouteId, string> = {
  overview: "#/", live: "#/live", sessions: "#/sessions", blocks: "#/blocks", egress: "#/egress",
  approvals: "#/approvals", inbox: "#/inbox", quarantine: "#/quarantine", policy: "#/policy",
  settings: "#/settings", health: "#/health", about: "#/about", setup: "#/setup",
  playground: "#/playground", "policy-dryrun": "#/policy-dryrun",
  cost: "#/cost",
  templates: "#/templates",
  pii: "#/pii",
  replay: "#/replay",
  marketplace: "#/marketplace",
  siem: "#/siem",
  "policy-editor": "#/policy-editor",
  "policy-ai": "#/policy-ai",
  servers: "#/servers",
  clients: "#/clients",
  compliance: "#/compliance",
  service: "#/service",
};
export function routeHref(id: RouteId): string {
  return ROUTE_HASH[id];
}

const SERVER_NAME = /^[A-Za-z0-9_-]{1,80}$/;
export function validServerName(name: unknown): name is string {
  return typeof name === "string" && SERVER_NAME.test(name);
}
export function serverHref(name: unknown): string | undefined {
  return validServerName(name) ? `#/server/${name}` : undefined;
}

/** The route of an address fragment; null for another fragment (the skip link): keep the view. */
export function parseRoute(hash: string): Route | null {
  if (hash === "" || hash === "#" || hash === "#/") return { id: "overview" };
  for (const id of ROUTES) if (id !== "overview" && hash === ROUTE_HASH[id]) return { id };
  let m = /^#\/session\/([0-9a-f]{16}|n1)$/.exec(hash);
  if (m?.[1]) return { id: "session", sid: m[1] };
  m = /^#(s-([0-9a-f]{16}|n1)(?:-[A-Za-z0-9-]{1,24})?)$/.exec(hash);
  if (m?.[1] && m[2] && validAnchor(m[1])) return { id: "session", sid: m[2], anchor: m[1] };
  m = /^#\/server\/([A-Za-z0-9_-]{1,80})$/.exec(hash);
  if (m?.[1]) return { id: "server", name: m[1] };
  return null;
}

export function safeHref(url: unknown): string | undefined {
  if (typeof url !== "string" || url.length === 0) return undefined;
  try { const u = new URL(url); return (u.protocol === "https:" || u.protocol === "http:") ? url : undefined; } catch { return undefined; }
}
