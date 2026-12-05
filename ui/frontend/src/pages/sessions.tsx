// Sessions: sortable (click on a column head) and searchable table of all sessions of the model, plus the counts of
// events by kind. A missing value is always last, whatever the direction.
import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { formatDateTime, formatInt } from "@/lib/format";
import { own } from "@/lib/own";
import { anchorHref, sessionHref, validSid } from "@/lib/safe-href";
import type { SessionRow } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { Dash, Note, PageIntro, StateBadge, kindText } from "@/components/bits";
import { flowControlName } from "@/components/session-strip";

const COLS = ["sid", "state", "start_ts", "end_ts", "profile", "events", "calls", "blocked", "asked", "stamped", "granted", "flow_trigger_seq"] as const;
type Col = (typeof COLS)[number];

function value(s: SessionRow, k: Col): string | number | null | undefined {
  switch (k) {
    case "sid": return s.sid;
    case "state": return s.state;
    case "start_ts": return s.start_ts;
    case "end_ts": return s.end_ts;
    case "profile": return s.profile;
    case "events": return s.events;
    case "calls": return s.calls;
    case "blocked": return s.blocked;
    case "asked": return s.asked;
    case "stamped": return s.stamped;
    case "granted": return s.granted;
    case "flow_trigger_seq": return s.flow_trigger_seq;
  }
}

function cmp(a: string | number | null | undefined, b: string | number | null | undefined): number {
  const na = a === null || a === undefined || a === "";
  const nb = b === null || b === undefined || b === "";
  if (na || nb) return na === nb ? 0 : na ? 1 : -1; // missing values always last
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a) < String(b) ? -1 : String(a) > String(b) ? 1 : 0;
}

const NUMERIC: Col[] = ["events", "calls", "blocked", "asked", "stamped", "granted"];

export function SessionsPage({ d }: { d: Dashboard }) {
  const [sort, setSort] = useState<{ key: Col; dir: 1 | -1 }>({ key: "start_ts", dir: -1 });
  const [query, setQuery] = useState("");
  const [onlyErrors, setOnlyErrors] = useState(false);
  const [onlyBlocked, setOnlyBlocked] = useState(false);
  const model = d.model;

  const list = useMemo(() => {
    if (!model) return [];
    const q = query.trim().toLowerCase();
    const rows = model.sessions.filter((s) => {
      if (q && ![s.sid, s.profile ?? "", s.file ?? ""].some((t) => t.toLowerCase().includes(q))) return false;
      if (onlyErrors && !(s.blocked > 0 || s.state === "error")) return false;
      if (onlyBlocked && !(s.blocked > 0)) return false;
      return true;
    });
    const { key, dir } = sort;
    return rows.slice().sort((a, b) => {
      const va = value(a, key);
      const vb = value(b, key);
      const missing = cmp(va, vb) !== 0 && (va === null || va === undefined || va === "" || vb === null || vb === undefined || vb === "");
      return cmp(va, vb) * (missing ? 1 : dir) || cmp(a.start_ts, b.start_ts);
    });
  }, [model, sort, query, onlyErrors, onlyBlocked]);

  if (!model) return <CardSkeleton lines={6} />;
  const trunc = model.summary.truncated;
  const byKind = model.summary.by_kind ?? {};
  const kinds = Object.keys(byKind).sort();
  const unvouched = model.summary.sessions_unvouched ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{de.sessionsPage.intro}</PageIntro>
      <label className="flex max-w-sm flex-col gap-1 text-xs text-muted-foreground">
        <span className="label-caps text-[13px]">{de.sessionsPage.search}</span>
        <Input type="search" value={query} maxLength={80} autoComplete="off" spellCheck={false} placeholder={de.sessionsPage.searchHint} onChange={(e) => setQuery(e.target.value)} className="text-foreground" />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => setOnlyErrors((v) => !v)}
          className={cn("rounded-full px-3 py-1 text-xs border", onlyErrors ? "bg-bad/10 border-bad text-bad" : "border-border text-muted-foreground")}
        >{de.session.filterErrors}</button>
        <button
          type="button"
          onClick={() => setOnlyBlocked((v) => !v)}
          className={cn("rounded-full px-3 py-1 text-xs border", onlyBlocked ? "bg-warn/10 border-warn text-warn" : "border-border text-muted-foreground")}
        >{de.session.filterBlocked}</button>
        {(query || onlyErrors || onlyBlocked) && (
          <button type="button" onClick={() => { setQuery(""); setOnlyErrors(false); setOnlyBlocked(false); }} className="text-xs text-muted-foreground underline">{de.session.filterReset}</button>
        )}
      </div>
      <p role="status" aria-live="polite" className="text-sm text-muted-foreground">
        {list.length === model.sessions.length ? de.sessionsPage.count(list.length) : de.sessionsPage.countOf(list.length, model.sessions.length)}
      </p>
      <Card>
        <CardContent>
          {model.sessions.length === 0 ? (
            <p className="grid min-h-24 place-items-center text-sm text-muted-foreground">Noch keine Sessions — Claude Code läuft noch nicht oder das Gateway ist noch nicht verbunden. Prüfe die Hook-Konfiguration in den Claude-Code-Einstellungen (<code>hooks</code>), um das Gateway einzubinden.</p>
          ) : list.length === 0 ? (
            <p className="grid min-h-24 place-items-center text-sm text-muted-foreground">{de.sessionsPage.noMatch}</p>
          ) : (
            <Table label={de.sessionsPage.tableLabel}>
              <TableHeader>
                <TableRow>
                  {COLS.map((k) => {
                    const active = sort.key === k;
                    return (
                      <TableHead key={k} aria-sort={active ? (sort.dir > 0 ? "ascending" : "descending") : "none"} className={NUMERIC.includes(k) ? "text-right" : undefined}>
                        <button
                          type="button"
                          className="label-caps inline-flex items-center gap-1 rounded-sm hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
                          onClick={() => setSort({ key: k, dir: active ? (sort.dir === 1 ? -1 : 1) : k === "start_ts" ? -1 : 1 })}
                        >
                          {own(de.sessionsPage.cols, k)}
                          {active ? (sort.dir > 0 ? <ArrowUp aria-hidden className="size-3" /> : <ArrowDown aria-hidden className="size-3" />) : null}
                        </button>
                      </TableHead>
                    );
                  })}
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((s) => (
                  <TableRow
                    key={s.sid}
                    onClick={(e) => {
                      if (!validSid(s.sid)) return;
                      if ((e.target as HTMLElement).closest("a,button")) return;
                      (e.currentTarget.querySelector("a") as HTMLAnchorElement | null)?.click();
                    }}
                    className={validSid(s.sid) ? "cursor-pointer transition-colors hover:bg-accent/40" : ""}
                  >
                    <TableCell className="whitespace-nowrap">{validSid(s.sid) ? <a href={sessionHref(s.sid)} className="rounded-sm underline underline-offset-2 hover:bg-accent"><code>{s.sid}</code></a> : <code>{s.sid}</code>}</TableCell>
                    <TableCell className="whitespace-nowrap"><StateBadge state={s.state} /></TableCell>
                    <TableCell className="whitespace-nowrap">{formatDateTime(s.start_ts)}</TableCell>
                    <TableCell className="whitespace-nowrap">{s.end_ts === null ? "–" : formatDateTime(s.end_ts)}</TableCell>
                    <TableCell>{s.profile || "–"}</TableCell>
                    <TableCell className="text-right">{formatInt(s.events)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.calls)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.blocked)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.asked)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.stamped)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.granted)}</TableCell>
                    <TableCell className="whitespace-nowrap">
                      {typeof s.flow_trigger_seq === "number" && validSid(s.sid)
                        ? <a href={anchorHref(`s-${s.sid}-${s.flow_trigger_seq}`)} className="rounded-sm font-semibold text-bad underline underline-offset-2 hover:bg-accent">{de.sessionsPage.flowBadge(flowControlName(s.flow_trigger_control), s.flow_trigger_seq)}</a>
                        : <Dash />}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      {trunc.sessions ? <Note>{de.texts.notShown(formatInt(trunc.sessions), de.sessionsPage.older)}</Note> : null}
      {unvouched ? <Note>{de.sessionsPage.unvouched(formatInt(unvouched), formatInt(model.summary.unvouched_rows ?? 0))}</Note> : null}
      {kinds.length ? (
        <section aria-labelledby="bykind-h" className="flex flex-col gap-2">
          <h2 id="bykind-h" className="label-caps text-[15px] font-bold">{de.sessionsPage.byKind}</h2>
          <Card>
            <CardContent>
              <Table label={de.sessionsPage.byKind}>
                <TableHeader><TableRow><TableHead>{de.sessionsPage.byKindCols.kind}</TableHead><TableHead>{de.sessionsPage.byKindCols.meaning}</TableHead><TableHead className="text-right">{de.sessionsPage.byKindCols.count}</TableHead></TableRow></TableHeader>
                <TableBody>
                  {kinds.map((k) => (
                    <TableRow key={k}>
                      <TableCell><code>{k}</code></TableCell>
                      <TableCell>{kindText(k) ?? <span className="text-muted-foreground">{de.sessionsPage.unknownEvent}</span>}</TableCell>
                      <TableCell className="text-right">{formatInt(own(byKind, k))}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </section>
      ) : null}
    </div>
  );
}
