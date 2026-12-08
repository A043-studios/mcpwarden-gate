// Small pieces the pages share. Everything from the log arrives as a prop and is rendered as a React text node.
import { Fragment } from "react";
import { AlertTriangle, CheckCircle2, CircleDot, CircleOff, Clock3, ShieldX, HelpCircle } from "lucide-react";
import { de } from "@/i18n/de";
import { own } from "@/lib/own";
import { anchorHref, sessionHref, validSid } from "@/lib/safe-href";
import { shortSid } from "@/lib/format";
import type { EventRow } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

export function kindText(kind: string): string | undefined { return own(de.texts.kinds, kind); }
export function outcomeText(outcome: string): string | undefined { return own(de.texts.outcomes, outcome); }
export function groupLabel(group: string): string { return own(de.texts.groups, group) ?? group; }
export function stateText(state: string): string { return own(de.sessions.state, state) ?? de.sessions.state.unknown ?? "?"; }
export function stateHint(state: string): string | undefined { return own(de.sessions.stateHint, state); }

/** Splits a tool name after ".", "_", "-", "/", ":" so that a break can be offered there (display only; every part stays text). */
export function toolParts(name: string): string[] {
  return name.split(/(?<=[._\-/:])/);
}

/** A tool name as text with a possible line break after each separator (a <wbr/> element between text nodes, never from data as HTML). */
export function ToolName({ name }: { name: string }) {
  const parts = toolParts(name);
  return (
    <code>
      {parts.map((p, i) => <Fragment key={i}>{i > 0 ? <wbr /> : null}{p}</Fragment>)}
    </code>
  );
}

export function StateBadge({ state }: { state: string }) {
  const known = state === "ended" || state === "open" || state === "stale";
  const Icon = state === "open" ? CircleDot : state === "stale" ? Clock3 : CircleOff;
  return <Badge variant={state === "stale" ? "warn" : "muted"} title={known ? stateHint(state) : undefined}><Icon aria-hidden />{stateText(state)}</Badge>;
}

/** A label set as text chips; null = the log did not carry the field. */
export function LabelChips({ labels, none = de.texts.unknownMark }: { labels: string[] | null | undefined; none?: string }) {
  if (labels === null || labels === undefined) return <span className="text-muted-foreground" title={de.texts.notLogged}>{none}</span>;
  if (labels.length === 0) return <span className="text-muted-foreground">{de.texts.none}</span>;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {labels.map((l, i) => (
        <code key={`${i}:${l}`} className={cn("rounded-sm border px-1 text-xs", l === "U" ? "border-warn/50 bg-warn-bg text-warn" : l === "D" ? "bg-muted font-bold" : "")}>{l}</code>
      ))}
    </span>
  );
}

export function SessionLink({ sid, text }: { sid: string; text?: string }) {
  return validSid(sid)
    ? <a href={sessionHref(sid)} className="rounded-sm underline underline-offset-2 hover:bg-accent"><code>{text ?? shortSid(sid)}</code></a>
    : <code>{sid}</code>;
}

export function SeqLink({ sid, seq }: { sid: string; seq: number | null | undefined }) {
  if (!validSid(sid) || typeof seq !== "number" || !Number.isInteger(seq) || seq < 0) return <span className="text-muted-foreground">–</span>;
  return <a href={anchorHref(`s-${sid}-${seq}`)} className="rounded-sm underline underline-offset-2 hover:bg-accent">{seq}</a>;
}

const OUT_ICON: Record<string, typeof CheckCircle2> = { blocked: ShieldX, asked: AlertTriangle, unknown: HelpCircle, failed: AlertTriangle };
const OUT_TONE: Record<string, string> = { blocked: "text-bad font-semibold", asked: "text-warn", failed: "text-warn", unknown: "text-warn", granted: "text-ok", allowed: "", stamped: "text-warn", denied: "text-bad" };

export function OutcomeCell({ outcome }: { outcome: string }) {
  const t = outcomeText(outcome);
  if (!t) return <span className="text-muted-foreground">–</span>;
  const Icon = own(OUT_ICON, outcome);
  return <span className={cn("inline-flex items-center gap-1", own(OUT_TONE, outcome))}>{Icon ? <Icon aria-hidden className="size-3.5 shrink-0" /> : null}{t}</span>;
}

export function KindCell({ e }: { e: Pick<EventRow, "kind" | "label"> & { mode?: string } }) {
  // the mode (stamp, ask, ...) stands under the event: a column of its own made the tables too wide
  return (
    <span>
      {e.label || kindText(e.kind) || e.kind} <code className="text-muted-foreground">{e.kind}</code>
      {e.mode ? <span className="block text-xs text-muted-foreground">{de.live.modeLabel}: {e.mode}</span> : null}
    </span>
  );
}

export function WhyCell({ e }: { e: Pick<EventRow, "control" | "reason"> }) {
  if (!e.control && !e.reason) return <span className="text-muted-foreground">–</span>;
  return <span>{e.control ? <code className="rounded-sm bg-muted px-1">{e.control}</code> : null}{e.reason ? ` ${e.reason}` : ""}</span>;
}

export function LabelsCell({ e }: { e: Pick<EventRow, "labels" | "labels_before"> }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <LabelChips labels={e.labels_before} />
      <span aria-label={de.texts.after}>→</span>
      <LabelChips labels={e.labels} />
    </span>
  );
}

export function Dash() { return <span className="text-muted-foreground">–</span>; }

export function Note({ children, tone = "warn" }: { children: React.ReactNode; tone?: "warn" | "muted" }) {
  return <p className={cn("text-sm", tone === "warn" ? "rounded-md border border-warn/40 bg-warn-bg px-3 py-2 text-warn" : "text-muted-foreground")}>{children}</p>;
}

export function PageIntro({ children }: { children: React.ReactNode }) {
  return <p className="max-w-3xl text-sm text-muted-foreground">{children}</p>;
}

/** A definition list row of key and value (cards with technical details). */
export function Kv({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5 sm:flex-row sm:gap-4">
      <dt className="label-caps w-44 shrink-0 text-[13px] text-muted-foreground">{k}</dt>
      <dd className="min-w-0 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}
