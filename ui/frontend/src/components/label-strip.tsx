// The label strip of a session as SVG: one segment per stretch of equal session labels along the seq axis, each
// with a pattern AND a letter (colour is never the only carrier), plus the mark of the first flow-protection trigger.
// Patterns are defined once (LabelPatternDefs, rendered once by the app). Everything from the log is text.
import { de } from "@/i18n/de";
import type { SessionRow } from "@/lib/types";

export type StripState = "none" | "U" | "D" | "UD" | "other";
const STATES: StripState[] = ["none", "U", "D", "UD", "other"];

export function stripState(s: string): StripState {
  return (STATES as string[]).includes(s) ? (s as StripState) : "other";
}

export function LabelPatternDefs() {
  const bg = (s: StripState) => <rect width="8" height="8" className={`pat-bg-${s}`} />;
  return (
    <svg aria-hidden focusable="false" width="0" height="0" className="absolute">
      <defs>
        <pattern id="pat-none" patternUnits="userSpaceOnUse" width="8" height="8">{bg("none")}</pattern>
        <pattern id="pat-U" patternUnits="userSpaceOnUse" width="8" height="8">{bg("U")}<path d="M-2,2 l4,-4 M0,8 l8,-8 M6,10 l4,-4" className="pat-fg-U" strokeWidth="2" /></pattern>
        <pattern id="pat-D" patternUnits="userSpaceOnUse" width="8" height="8">{bg("D")}<circle cx="4" cy="4" r="1.8" className="pat-fgf-D" /></pattern>
        <pattern id="pat-UD" patternUnits="userSpaceOnUse" width="8" height="8">{bg("UD")}<path d="M-2,2 l4,-4 M0,8 l8,-8 M6,10 l4,-4" className="pat-fg-UD" strokeWidth="2" /><path d="M-2,6 l4,4 M0,0 l8,8 M6,-2 l4,4" className="pat-fg-UD" strokeWidth="2" /></pattern>
        <pattern id="pat-other" patternUnits="userSpaceOnUse" width="8" height="8">{bg("other")}<rect width="4" height="4" className="pat-fgf-other" /><rect x="4" y="4" width="4" height="4" className="pat-fgf-other" /></pattern>
      </defs>
    </svg>
  );
}

/** Small swatch of one state for legends (HTML, not SVG: a bordered box with the letter). */
export function StripKey({ state }: { state: StripState }) {
  return (
    <svg aria-hidden width="30" height="16" viewBox="0 0 30 16" className="shrink-0">
      <rect x="0.5" y="0.5" width="29" height="15" rx="3" fill={`url(#pat-${state})`} stroke="var(--foreground)" />
      <text x="15" y="8" textAnchor="middle" dominantBaseline="central" fontSize="10" fontWeight="700" fill="var(--foreground)" stroke="var(--card)" strokeWidth="3" paintOrder="stroke">{de.labels.mark[state]}</text>
    </svg>
  );
}

export function StripLegend() {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground" aria-label="Legende">
      {STATES.map((s) => <li key={s} className="flex items-center gap-1.5"><StripKey state={s} />{de.labels.legend[s]}</li>)}
    </ul>
  );
}

const W = 600;

export function LabelStrip({ session }: { session: SessionRow }) {
  const strip = session.strip;
  const segs = strip?.known !== false && strip ? strip.segments.filter((g) => Number.isFinite(g.from_seq) && Number.isFinite(g.to_seq)) : [];
  if (segs.length === 0) return <span className="text-xs text-muted-foreground">{de.labels.unknown}</span>;
  const trig = typeof session.flow_trigger_seq === "number" ? session.flow_trigger_seq : null;
  let lo = Math.min(...segs.map((g) => g.from_seq));
  let hi = Math.max(...segs.map((g) => g.to_seq));
  if (trig !== null) { lo = Math.min(lo, trig); hi = Math.max(hi, trig); }
  const span = hi - lo + 1;
  const x = (v: number) => ((v - lo) / span) * W;
  const control = session.flow_trigger_control === "integrity" || session.flow_trigger_control === "rule_of_two" ? session.flow_trigger_control : "?";
  const label = de.labels.stripLabel(segs.length, lo, hi) + (trig !== null ? `. ${de.labels.trigger(trig, control)}` : "");
  const mx = trig !== null ? Math.min(W - 2, x(trig) + 1) : 0;

  return (
    <svg role="img" aria-label={label} viewBox={`0 0 ${W} 20`} preserveAspectRatio="none" className="h-5 w-full min-w-24 overflow-visible rounded-sm">
      {segs.map((g, i) => {
        const state = stripState(g.state);
        const x0 = x(g.from_seq);
        return <rect key={i} x={x0} y="3" width={Math.max(3, x(g.to_seq + 1) - x0)} height="14" fill={`url(#pat-${state})`} stroke="var(--foreground)" strokeOpacity="0.5" strokeWidth="1" vectorEffect="non-scaling-stroke" />;
      })}
      {trig !== null ? (
        <g>
          <line x1={mx} x2={mx} y1="0" y2="20" stroke="var(--bad)" strokeWidth="3" vectorEffect="non-scaling-stroke" />
        </g>
      ) : null}
    </svg>
  );
}
