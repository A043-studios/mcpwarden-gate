// The answer of GET /api/v1/inbox (only with --inbox), checked and cut to what the page reads; and the rules for what a
// decision may show. Port of cleanInbox in the first interface (inbox.js). Every string stays a string: it is rendered
// as a React text node, never as markup, and never in an attribute.
import type { InboxDest, InboxRequest } from "./types";

const ID = /^[0-9a-f]{32}$/;

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);
const str = (v: unknown, max = 6000): string => (typeof v === "string" ? v.slice(0, max) : "");
const strs = (v: unknown, max = 100): string[] => (Array.isArray(v) ? v.slice(0, max).map((x) => str(x, 300)) : []);

export function validRequestId(id: unknown): id is string {
  return typeof id === "string" && ID.test(id);
}

/** `null` when the answer is not what the page reads. `now` is performance.now() of the moment the answer came. */
export function cleanInbox(body: unknown, now: number): { requests: InboxRequest[]; invalid: number } | null {
  if (!isObj(body) || !Array.isArray(body.requests) || body.requests.length > 100) return null;
  const requests: InboxRequest[] = [];
  for (const r of body.requests as unknown[]) {
    if (!isObj(r) || !validRequestId(r.id) || !isNum(r.remaining_s)) return null;
    const form = isObj(r.form) ? r.form : {};
    const facts = isObj(form.facts) ? form.facts : {};
    const preview: [string, string][] = [];
    if (isObj(r.preview)) for (const k of Object.keys(r.preview).slice(0, 20)) preview.push([str(k, 200), str(r.preview[k], 500)]);
    const dests: InboxDest[] = Array.isArray(facts.destinations)
      ? (facts.destinations as unknown[]).slice(0, 50).map((d) => {
          const x = isObj(d) ? d : {};
          return { raw: str(x.raw, 300), effective: str(x.effective, 300), host: str(x.host, 300), kind: str(x.kind, 20), flags: strs(x.flags, 10) };
        })
      : [];
    const total = facts.dest_total;
    requests.push({
      id: r.id, tool: str(r.tool, 300), control: str(r.control, 80), reason: str(r.reason, 600),
      labels: strs(r.labels_before, 10), names: strs(r.args_names), message: str(form.message),
      foreign: strs(facts.foreign, 50), hidden: strs(facts.obfuscated, 50), dests, preview,
      destTotal: typeof total === "number" && Number.isInteger(total) && total >= 0 ? total : dests.length,
      more: typeof r.preview_more === "number" && Number.isInteger(r.preview_more) ? r.preview_more : 0,
      remaining: r.remaining_s,
      at: now, // when this request's remaining_s was true: the time left counts from here
    });
  }
  return { requests, invalid: typeof body.invalid === "number" && Number.isInteger(body.invalid) ? body.invalid : 0 };
}

/** Seconds left of a request, counted from the answer that brought it (never from the page's own clock start). */
export function secondsLeft(req: Pick<InboxRequest, "remaining" | "at">, now: number): number {
  return req.remaining - (now - req.at) / 1000;
}

export function leftText(sec: number): string {
  if (!Number.isFinite(sec) || sec <= 0) return "abgelaufen";
  const n = Math.floor(sec);
  return `noch ${Math.floor(n / 60)}:${String(n % 60).padStart(2, "0")} min`;
}

/** The German text for a failed decision (docs/SPEC-inbox.md, Entscheidungen 5b: 401/403/404/409/410/429/503). */
export const FAILS: Readonly<Record<number, string>> = {
  410: "Die Anfrage ist abgelaufen. Das Gateway hat den Aufruf abgelehnt.",
  404: "Die Anfrage ist nicht (mehr) offen.",
  409: "Über diese Anfrage wurde schon entschieden.",
  429: "Zu viele Entscheidungen in kurzer Zeit. Einen Moment warten und erneut versuchen.",
  403: "Die Entscheidung wurde abgewiesen (CSRF-Wert oder Herkunft). Es wurde nichts entschieden; erneut versuchen oder die Seite neu laden.",
  401: "Kein gültiger Token: die URL aus dem Terminal erneut öffnen.",
  400: "Die Entscheidung war fehlerhaft; es wurde nichts entschieden.",
  415: "Die Entscheidung war fehlerhaft; es wurde nichts entschieden.",
  503: "Der Posteingang ist nicht verfügbar (Schlüssel oder Verzeichnis).",
  0: "Keine Verbindung zum Dashboard (getrennt). Es wurde nichts entschieden.",
};

export function failText(status: number): string {
  return FAILS[status] ?? `Die Entscheidung konnte nicht gesendet werden (Code ${status}). Es wurde nichts entschieden.`;
}

/** After these the request is gone for good: the dialog closes. */
export function failEndsRequest(status: number): boolean {
  return status === 404 || status === 409 || status === 410;
}
