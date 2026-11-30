// The label strip of the session page: one segment per stretch of equal session labels along the seq axis, a pattern AND
// a letter in each (colour is never the only carrier), the mark of the first flow-protection trigger, a legend, and the
// same data again as a table. Patterns come from LabelPatternDefs (rendered once by the app).
import { Flag } from "lucide-react";
import { de } from "@/i18n/de";
import { formatInt } from "@/lib/format";
import { own } from "@/lib/own";
import type { SessionRow } from "@/lib/types";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Note } from "@/components/bits";
import { StripLegend, stripState, type StripState } from "@/components/label-strip";

const W = 1000; // width of the drawing in its own units (it scales to the page)
const BAR_Y = 26;
const BAR_H = 30;
const MAX_TABLE = 60;

export function flowControlName(c: string | null | undefined): string {
  return c === "integrity" || c === "rule_of_two" ? c : de.session.flow.unknownControl;
}

export function SessionStrip({ session }: { session: SessionRow }) {
  const strip = session.strip;
  const segs = strip && strip.known !== false ? strip.segments.filter((g) => Number.isFinite(g.from_seq) && Number.isFinite(g.to_seq)) : [];
  return (
    <Card aria-labelledby="strip-h">
      <CardHeader><CardTitle id="strip-h">{de.session.strip.title}</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-3">
        {segs.length === 0 ? <p className="text-sm text-muted-foreground">{de.session.strip.unknown}</p> : <Drawing session={session} segs={segs} />}
      </CardContent>
    </Card>
  );
}

function Drawing({ session, segs }: { session: SessionRow; segs: NonNullable<SessionRow["strip"]>["segments"] }) {
  const trig = typeof session.flow_trigger_seq === "number" && Number.isFinite(session.flow_trigger_seq) ? session.flow_trigger_seq : null;
  const control = flowControlName(session.flow_trigger_control);
  let lo = Math.min(...segs.map((g) => g.from_seq));
  let hi = Math.max(...segs.map((g) => g.to_seq));
  if (trig !== null) { lo = Math.min(lo, trig); hi = Math.max(hi, trig); }
  const span = hi - lo + 1;
  const x = (v: number) => ((v - lo) / span) * W;
  const mx = trig !== null ? Math.min(W - 1, x(trig) + 1) : 0;
  const flip = mx > W - 190;
  const label = de.session.strip.label(segs.length, lo, hi) + (trig !== null ? `, ${de.session.strip.triggerAria(trig, control)}` : "");
  const cut = session.strip?.truncated ?? 0;

  return (
    <>
      <svg viewBox={`0 0 ${W} 86`} role="img" aria-label={label} preserveAspectRatio="xMidYMid meet" className="h-auto w-full">
        {segs.map((g, i) => {
          const state: StripState = stripState(g.state);
          const x0 = x(g.from_seq);
          const w = Math.max(3, x(g.to_seq + 1) - x0);
          const name = own(de.session.strip.names, state) ?? state;
          return (
            <g key={`${i}:${g.from_seq}`}>
              <title>{de.session.strip.segTitle(g.from_seq, g.to_seq, name, (g.labels ?? []).join(", "))}</title>
              <rect x={x0} y={BAR_Y} width={w} height={BAR_H} fill={`url(#pat-${state})`} stroke="var(--foreground)" strokeOpacity="0.55" strokeWidth="1" vectorEffect="non-scaling-stroke" />
              {w >= 26 ? (
                <text x={x0 + w / 2} y={BAR_Y + BAR_H / 2} textAnchor="middle" dominantBaseline="central" fontSize="16" fontWeight="700" fill="var(--foreground)" stroke="var(--card)" strokeWidth="4" paintOrder="stroke">{de.labels.mark[state]}</text>
              ) : null}
            </g>
          );
        })}
        <text x="0" y="78" fontSize="13" fill="var(--muted-foreground)">{`seq ${lo}`}</text>
        <text x={W} y="78" fontSize="13" textAnchor="end" fill="var(--muted-foreground)">{`seq ${hi}`}</text>
        {trig !== null ? (
          <g>
            <title>{de.session.strip.triggerAria(trig, control)}</title>
            <line x1={mx} x2={mx} y1="8" y2={BAR_Y + BAR_H + 6} stroke="var(--bad)" strokeWidth="3" vectorEffect="non-scaling-stroke" />
            <polygon points={`${mx - 7},2 ${mx + 7},2 ${mx},14`} fill="var(--bad)" />
            <text x={mx + (flip ? -12 : 12)} y="14" fontSize="14" fontWeight="700" textAnchor={flip ? "end" : "start"} fill="var(--bad)">{de.session.strip.triggerText(control, trig)}</text>
          </g>
        ) : null}
      </svg>
      {cut > 0 ? <Note>{de.session.strip.moreSegments(formatInt(cut))}</Note> : null}
      <StripLegend />
      {trig !== null ? (
        <p className="flex items-center gap-1.5 text-xs text-muted-foreground"><Flag aria-hidden className="size-3.5 text-bad" />{de.session.strip.triggerNote(control)}</p>
      ) : null}
      <details>
        <summary className="cursor-pointer rounded-sm text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">{de.session.strip.table}</summary>
        <div className="mt-2">
          <Table label={de.session.strip.tableLabel}>
            <TableHeader><TableRow><TableHead>{de.session.strip.cols.seq}</TableHead><TableHead>{de.session.strip.cols.state}</TableHead><TableHead>{de.session.strip.cols.labels}</TableHead></TableRow></TableHeader>
            <TableBody>
              {segs.slice(0, MAX_TABLE).map((g, i) => (
                <TableRow key={`${i}:${g.from_seq}`}>
                  <TableCell>{de.session.strip.range(g.from_seq, g.to_seq)}</TableCell>
                  <TableCell>{own(de.session.strip.names, stripState(g.state))}</TableCell>
                  <TableCell>{(g.labels ?? []).join(", ") || "–"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          {segs.length > MAX_TABLE ? <p className="mt-2 text-xs text-muted-foreground">{de.session.strip.tableMore(segs.length - MAX_TABLE)}</p> : null}
        </div>
      </details>
    </>
  );
}
