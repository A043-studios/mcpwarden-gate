import { AlertTriangle, CheckCircle2, HelpCircle, ShieldX } from "lucide-react";
import { de } from "@/i18n/de";
import { chainNotes, chainState, logRewritten, type ChainState } from "@/lib/chain";
import type { Model } from "@/lib/types";
import { cn } from "@/lib/utils";

const MAX_LIST = 20;
const TONE: Record<ChainState, string> = {
  ok: "border-ok/40 bg-ok-bg text-ok",
  warn: "border-warn/40 bg-warn-bg text-warn",
  broken: "border-bad/50 bg-bad-bg text-bad",
  unknown: "border-bad/50 bg-bad-bg text-bad",
};
const ICON: Record<ChainState, typeof CheckCircle2> = { ok: CheckCircle2, warn: AlertTriangle, broken: ShieldX, unknown: HelpCircle };

/** Compact chain status; on every page that has a model. The log's own finding texts are shown as text nodes. */
export function ChainBanner({ model, readErrors }: { model: Model; readErrors: number }) {
  const state = chainState(model);
  const Icon = ICON[state];
  const findings = model.chain.ordered.filter((f) => f.code !== "unparsable_line");
  const notes = chainNotes(model).map((n) => {
    const t = de.chain.notes[n.key];
    return typeof t === "function" ? t(n.count ?? 0) : (t ?? "");
  }).filter(Boolean);
  if (readErrors > 0) notes.push(de.chain.readErrors(readErrors));
  const hasDetails = findings.length > 0 || notes.length > 0;
  const urgent = state === "broken" || state === "unknown";

  return (
    <div role={urgent ? "alert" : "status"} className={cn("rounded-xl border px-4 py-3", TONE[state])}>
      <div className="flex items-start gap-3">
        <Icon aria-hidden className="mt-0.5 size-5 shrink-0" />
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold">{de.chain.heading[state]}</p>
          <p className="text-sm">{de.chain.lead[state]}</p>
          {logRewritten(model) ? <p className="mt-1 border-l-4 border-current pl-2 text-sm font-semibold">{de.chain.rewritten}</p> : null}
          {hasDetails ? (
            <details className="mt-1 text-sm">
              <summary className="cursor-pointer rounded-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">{de.chain.details} ({findings.length > 0 ? de.chain.findings(findings.length) : notes.length})</summary>
              <ul className="mt-1 list-disc space-y-0.5 pl-5">
                {notes.map((t) => <li key={t}>{t}</li>)}
                {findings.slice(0, MAX_LIST).map((f, i) => <li key={`${f.code}:${i}`}><code>{f.text}</code></li>)}
                {findings.length > MAX_LIST ? <li>{de.chain.more(findings.length - MAX_LIST)}</li> : null}
              </ul>
            </details>
          ) : null}
        </div>
      </div>
    </div>
  );
}
