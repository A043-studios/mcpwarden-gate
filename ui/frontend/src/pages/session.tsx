// Session detail: header cards, the label strip, the flow-protection card and the timeline (with "Warum" and the labels
// before and after each event). The timeline is read by cursor; a rebuilt page keeps focus and scroll because rows are
// keyed by their anchor and the page only changes state when the data changed. An anchor (#s-<sid>-<seq>) opens this
// page and puts the focus on the row.
import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { ChevronDown, Flag } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { useSessionEvents } from "@/hooks/use-events";
import { formatDateTime, formatInt, formatRel } from "@/lib/format";
import { cn } from "@/lib/utils";
import { anchorHref } from "@/lib/safe-href";
import type { EventRow, SessionRow } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { Dash, ToolName, KindCell, Kv, LabelChips, LabelsCell, Note, OutcomeCell, StateBadge, WhyCell, stateHint } from "@/components/bits";
import { SessionStrip, flowControlName } from "@/components/session-strip";
import { validAnchor } from "@/lib/safe-href";

const PAGE = 200;

function downloadEvents(events: EventRow[], sid: string, format: "json" | "csv") {
  let content: string;
  let mime: string;
  let filename: string;
  if (format === "json") {
    content = JSON.stringify(events, null, 2);
    mime = "application/json";
    filename = `events-${sid}.json`;
  } else {
    const cols: (keyof EventRow)[] = ["seq", "ts", "kind", "tool", "outcome", "control", "reason", "duration_ms", "mode"];
    const header = cols.join(",");
    const rows = events.map((e) =>
      cols.map((k) => JSON.stringify(e[k] ?? "")).join(",")
    );
    content = [header, ...rows].join("\n");
    mime = "text/csv";
    filename = `events-${sid}.csv`;
  }
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function StatCard({ title, value, sub }: { title: string; value: React.ReactNode; sub?: string }) {
  return (
    <Card className="gap-2 py-4">
      <CardContent className="flex flex-col gap-1">
        <h2 className="label-caps text-[14px] font-medium text-muted-foreground">{title}</h2>
        <div className="text-3xl font-bold leading-tight tabular-nums">{value}</div>
        {sub ? <p className="text-xs text-muted-foreground tabular-nums">{sub}</p> : null}
      </CardContent>
    </Card>
  );
}

function FlowCard({ sess }: { sess: SessionRow }) {
  const seq = sess.flow_trigger_seq;
  const control = flowControlName(sess.flow_trigger_control);
  let body: React.ReactNode;
  if (seq === undefined) body = <span className="text-muted-foreground">{de.session.flow.noInfo}</span>;
  else if (seq === null) body = de.session.flow.notTriggered;
  else if (sess.flow_trigger_in_view) {
    body = <a href={anchorHref(`s-${sess.sid}-${seq}`)} className="rounded-sm font-semibold text-bad underline underline-offset-2 hover:bg-accent">{de.session.flow.triggered(seq, control)}</a>;
  } else body = de.session.flow.older(seq, control);
  return (
    <Card aria-labelledby="flow-h">
      <CardHeader><CardTitle id="flow-h" className="flex items-center gap-2"><Flag aria-hidden className="size-4" />{de.session.flow.title}</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-2">
        <p className="text-base">{body}</p>
        <p className="text-xs text-muted-foreground">{de.session.flow.explain}</p>
      </CardContent>
    </Card>
  );
}

function Header({ sess }: { sess: SessionRow }) {
  return (
    <>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5 [&>*]:min-w-0">
        <StatCard title={de.session.cards.state} value={<StateBadge state={sess.state} />} sub={stateHint(sess.state)} />
        <StatCard title={de.session.cards.calls} value={formatInt(sess.calls)} sub={de.session.callsSub(formatInt(sess.events))} />
        <StatCard title={de.session.cards.blocked} value={formatInt(sess.blocked)} />
        <StatCard title={de.session.cards.asked} value={formatInt(sess.asked)} sub={de.session.askedSplit(formatInt(sess.granted), formatInt(sess.stamped))} />
        <StatCard title={de.session.cards.labelsEnd} value={<LabelChips labels={sess.labels_end} />} />
      </div>
      <Card aria-labelledby="det-h">
        <CardHeader><CardTitle id="det-h">{de.session.details}</CardTitle></CardHeader>
        <CardContent>
          <dl className="flex flex-col gap-2 text-sm">
            <Kv k={de.session.kv.file}>{sess.file || "–"}</Kv>
            <Kv k={de.session.kv.profile}>{sess.profile || "–"}</Kv>
            <Kv k={de.session.kv.start}>{formatDateTime(sess.start_ts)}</Kv>
            <Kv k={de.session.kv.end}>{sess.end_ts === null ? "–" : formatDateTime(sess.end_ts)}</Kv>
            <Kv k={de.session.kv.version}>{sess.gateway_version || "–"}</Kv>
            <Kv k={de.session.kv.policy}>{sess.policy_sha256 ? <code>{sess.policy_sha256}</code> : "–"}</Kv>
            <Kv k={de.session.kv.lock}>{sess.lock_sha256 ? <code>{sess.lock_sha256}</code> : "–"}</Kv>
          </dl>
        </CardContent>
      </Card>
    </>
  );
}

export function SessionPage({ d, sid, anchor }: { d: Dashboard; sid: string; anchor?: string }) {
  const { sess, bucket, sig } = useSessionEvents(d, sid);
  const [shown, setShown] = useState(PAGE);
  const [newestFirst, setNewestFirst] = useState(false);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [collapsed, setCollapsed] = useState(false);
  const focusedFor = useRef("");

  function toggleExpand(anchor: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      next.has(anchor) ? next.delete(anchor) : next.add(anchor);
      return next;
    });
  }
  const events = bucket?.events;

  const ordered: EventRow[] = useMemo(() => {
    const list = events ?? [];
    return newestFirst ? list.slice().reverse() : list;
    // `sig` says the rows of the bucket (a ref) changed
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [events, newestFirst, sig]);

  // a new session: back to the first page
  useEffect(() => { setShown(PAGE); setNewestFirst(false); setExpanded(new Set()); focusedFor.current = ""; }, [sid]);

  // an anchor: show enough rows, then go to the row once (after it exists) and put the focus on it
  // (not memoised: `ordered` can be the very array of the bucket, which grows in place)
  const anchorIndex = anchor ? ordered.findIndex((e) => e.anchor === anchor) : -1;
  useEffect(() => { if (anchorIndex >= shown) setShown(anchorIndex + 1); }, [anchorIndex, shown]);
  useEffect(() => {
    if (!anchor || anchorIndex < 0 || anchorIndex >= shown || focusedFor.current === anchor) return;
    const row = validAnchor(anchor) ? document.getElementById(anchor) : null;
    if (!row) return;
    focusedFor.current = anchor;
    row.scrollIntoView({ block: "center" });
    row.focus({ preventScroll: true });
  }, [anchor, anchorIndex, shown, sig]);

  if (!d.model) return <CardSkeleton lines={6} />;
  if (!sess) return <Note>{de.session.notInModel}</Note>;
  const loaded = !!bucket?.loaded;
  const rows = ordered.slice(0, shown);

  return (
    <div className="flex flex-col gap-4">
      <p><a href="#/sessions" className="label-caps rounded-sm text-[14px] underline underline-offset-4 hover:bg-accent">← {de.session.back}</a></p>
      <Header sess={sess} />
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
        <div className="lg:col-span-2"><SessionStrip session={sess} /></div>
        <FlowCard sess={sess} />
      </div>

      <Card aria-labelledby="tl-h">
        <CardHeader className="flex-row flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => setCollapsed((v) => !v)}
            aria-expanded={!collapsed}
            aria-controls="tl-body"
            className="flex items-center gap-2 rounded-sm focus-visible:outline-2 focus-visible:outline-ring"
          >
            <CardTitle id="tl-h">{de.session.timeline.title}</CardTitle>
            <ChevronDown
              aria-hidden
              className={cn("size-4 text-muted-foreground transition-transform duration-200", collapsed && "-rotate-90")}
            />
          </button>
          {loaded && !collapsed ? (
            <div className="flex items-center gap-2">
              {loaded ? <Button variant="outline" size="sm" onClick={() => downloadEvents(rows, sid, "json")}>{de.session.export.json}</Button> : null}
              {loaded ? <Button variant="outline" size="sm" onClick={() => downloadEvents(rows, sid, "csv")}>{de.session.export.csv}</Button> : null}
              <Button variant="outline" size="sm" onClick={() => setNewestFirst((v) => !v)}>{newestFirst ? de.session.timeline.oldestFirst : de.session.timeline.newestFirst}</Button>
            </div>
          ) : null}
        </CardHeader>
        <AnimatePresence initial={false}>
          {!collapsed && (
            <motion.div
              id="tl-body"
              key="tl-body"
              initial={{ height: 0, opacity: 0 }}
              animate={{ height: "auto", opacity: 1 }}
              exit={{ height: 0, opacity: 0 }}
              transition={{ duration: 0.22, ease: "easeInOut" }}
              style={{ overflow: "hidden" }}
            >
              <CardContent className="flex flex-col gap-3">
                {!loaded ? <p className="text-sm text-muted-foreground">{de.session.timeline.loading}</p> : null}
                {sess.events_truncated ? <Note>{de.session.timeline.older(formatInt(sess.events_truncated))}</Note> : null}
                {bucket?.error ? <Note>{de.session.timeline.loadError}</Note> : null}
                {loaded && ordered.length === 0 ? <p className="text-sm text-muted-foreground">{de.session.timeline.empty}</p> : null}
                {loaded && ordered.length > 0 ? (
                  <Table label={de.session.timeline.tableLabel}>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="w-6" />
                        {Object.values(de.session.timeline.cols).map((c) => <TableHead key={c}>{c}</TableHead>)}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {rows.map((e, i) => {
                        const isExpanded = expanded.has(e.anchor || `i${i}`);
                        const key = e.anchor || `i${i}`;
                        return (
                          <>
                            <TableRow
                              key={key}
                              id={e.anchor || undefined}
                              tabIndex={e.anchor ? -1 : undefined}
                              className={(e.anchor !== "" && e.anchor === anchor ? "bg-accent/60 outline-2 outline-ring" : "") + " cursor-pointer"}
                              onClick={() => toggleExpand(key)}
                            >
                              <TableCell className="w-6 pr-0">
                                <span style={{ display: "inline-block", transform: isExpanded ? "rotate(90deg)" : "none", transition: "transform 0.15s" }}>›</span>
                              </TableCell>
                              <TableCell>{e.seq === null ? "–" : formatInt(e.seq)}</TableCell>
                              <TableCell className="whitespace-nowrap">{formatRel(e.rel_ms)}</TableCell>
                              <TableCell className="min-w-44"><KindCell e={e} /></TableCell>
                              <TableCell className="min-w-[14ch] [overflow-wrap:anywhere]">{e.tool ? <ToolName name={e.tool} /> : <Dash />}</TableCell>
                              <TableCell className="[overflow-wrap:anywhere]"><OutcomeCell outcome={e.outcome} /></TableCell>
                              <TableCell className="min-w-56"><WhyCell e={e} /></TableCell>
                              <TableCell className="whitespace-nowrap tabular-nums text-muted-foreground">
                                {e.duration_ms != null ? (e.duration_ms < 1000 ? `${e.duration_ms} ms` : `${(e.duration_ms / 1000).toFixed(1).replace(".", ",")} s`) : null}
                              </TableCell>
                              <TableCell className="whitespace-nowrap"><LabelsCell e={e} /></TableCell>
                            </TableRow>
                            {isExpanded && (
                              <TableRow key={`${key}-detail`}>
                                <TableCell colSpan={9} className="bg-muted/40 px-6 py-3">
                                  <div className="grid grid-cols-2 gap-2 text-sm md:grid-cols-3">
                                    {e.tool && <Kv k="Tool"><code>{e.tool}</code></Kv>}
                                    {e.control && <Kv k="Kontrolle"><code>{e.control}</code></Kv>}
                                    {e.reason && <Kv k="Grund">{e.reason}</Kv>}
                                    {e.mode && <Kv k="Modus">{e.mode}</Kv>}
                                    {e.duration_ms != null && <Kv k="Dauer">{`${e.duration_ms} ms`}</Kv>}
                                    {e.labels_before && e.labels_before.length > 0 && <Kv k="Labels davor">{e.labels_before.join(", ")}</Kv>}
                                    {e.labels && e.labels.length > 0 && <Kv k="Labels danach">{e.labels.join(", ")}</Kv>}
                                    {e.anchor && <Kv k="Anker"><code>{e.anchor}</code></Kv>}
                                  </div>
                                </TableCell>
                              </TableRow>
                            )}
                          </>
                        );
                      })}
                    </TableBody>
                  </Table>
                ) : null}
                {ordered.length > shown ? (
                  <p className="flex flex-wrap items-center gap-3 text-sm">
                    {de.session.timeline.moreHidden(ordered.length - shown)}
                    <Button variant="outline" size="sm" onClick={() => setShown((n) => n + PAGE)}>{de.session.timeline.showMore(Math.min(PAGE, ordered.length - shown))}</Button>
                  </p>
                ) : null}
              </CardContent>
            </motion.div>
          )}
        </AnimatePresence>
      </Card>
    </div>
  );
}
