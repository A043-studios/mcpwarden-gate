// Live feed: the newest events over the newest sessions, with filters (kind, outcome, tool, control), a pause button and
// the state of each session ("laufend" means only: no session_end in the log; what happened to it is not in the log).
import { useEffect, useMemo, useState } from "react";
import { Pause, Play } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { useFeed, type FeedRow } from "@/hooks/use-events";
import { formatDateTime } from "@/lib/format";
import { shortSid } from "@/lib/format";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { cn } from "@/lib/utils";
import { Dash, ToolName, KindCell, LabelsCell, Note, OutcomeCell, PageIntro, SeqLink, SessionLink, StateBadge, WhyCell, groupLabel, outcomeText } from "@/components/bits";
import type { ConnState } from "@/lib/types";

const MAX_SHOWN = 300;

function LiveStatusChip({ conn, retryAt, lastHintAt }: { conn: ConnState; retryAt: number; lastHintAt: number }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const retrySecs = Math.max(0, Math.ceil((retryAt - now) / 1000));
  const ageSecs = lastHintAt > 0 ? Math.floor((now - lastHintAt) / 1000) : -1;

  if (conn === "disconnected") {
    return (
      <span role="status" aria-live="polite"
        className="inline-flex items-center gap-1.5 rounded-full border border-warn/40 bg-warn-bg px-2.5 py-0.5 text-xs text-warn">
        <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-warn" />
        {de.live.statusDisconnected(retrySecs)}
      </span>
    );
  }
  if (conn === "connecting") {
    return (
      <span role="status" aria-live="polite"
        className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs text-muted-foreground">
        <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-muted-foreground dot-blink" />
        {de.live.statusConnecting}
      </span>
    );
  }
  return (
    <span role="status" aria-live="polite"
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs",
        ageSecs > 30 ? "border-muted text-muted-foreground" : "border-ok/30 bg-ok/5 text-ok"
      )}>
      <span aria-hidden className={cn("size-1.5 shrink-0 rounded-full", ageSecs > 30 ? "bg-muted-foreground" : "bg-ok dot-pulse")} />
      {ageSecs >= 0 ? de.live.statusLive(ageSecs) : de.live.statusConnecting}
    </span>
  );
}

export function LivePage({ d }: { d: Dashboard }) {
  const feed = useFeed(d);
  const [group, setGroup] = useState("");
  const [outcome, setOutcome] = useState("");
  const [tool, setTool] = useState("");
  const [control, setControl] = useState("");
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<Set<string>>(new Set());

  const toggle = () => {
    if (paused) { setPaused(false); setFrozen(new Set()); } else { setPaused(true); setFrozen(new Set(feed.rows.map((r) => r.key))); }
  };

  const { shown, pending, matching } = useMemo(() => {
    const tl = tool.toLowerCase();
    const cl = control.toLowerCase();
    const shown: FeedRow[] = [];
    let pending = 0;
    let matching = 0;
    for (const e of feed.rows) {
      if (group && e.group !== group) continue;
      if (outcome && e.outcome !== outcome) continue;
      if (tl && !e.tool.toLowerCase().includes(tl)) continue;
      if (cl && !e.control.toLowerCase().includes(cl)) continue;
      if (paused && !frozen.has(e.key)) { pending += 1; continue; }
      matching += 1;
      if (shown.length < MAX_SHOWN) shown.push(e);
    }
    return { shown, pending, matching };
  }, [feed.rows, group, outcome, tool, control, paused, frozen]);

  if (!d.model) return <CardSkeleton lines={5} />;
  const chips = feed.sids.slice(0, 8);

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start justify-between gap-4">
        <PageIntro>{de.live.intro}</PageIntro>
        <LiveStatusChip conn={d.conn} retryAt={d.retryAt} lastHintAt={d.lastHintAt} />
      </div>
      <div role="group" aria-label={de.live.filters} className="flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          <span className="label-caps text-[13px]">{de.live.art}</span>
          <Select value={group} onChange={(e) => setGroup(e.target.value)} className="text-foreground">
            <option value="">{de.live.all}</option>
            {Object.keys(de.texts.groups).map((k) => <option key={k} value={k}>{groupLabel(k)}</option>)}
          </Select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          <span className="label-caps text-[13px]">{de.live.result}</span>
          <Select value={outcome} onChange={(e) => setOutcome(e.target.value)} className="text-foreground">
            <option value="">{de.live.all}</option>
            {Object.keys(de.texts.outcomes).map((k) => <option key={k} value={k}>{outcomeText(k)}</option>)}
          </Select>
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          <span className="label-caps text-[13px]">{de.live.tool}</span>
          <Input type="search" value={tool} maxLength={80} autoComplete="off" spellCheck={false} onChange={(e) => setTool(e.target.value)} className="w-44 text-foreground" />
        </label>
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          <span className="label-caps text-[13px]">{de.live.control}</span>
          <Input type="search" value={control} maxLength={80} autoComplete="off" spellCheck={false} onChange={(e) => setControl(e.target.value)} className="w-44 text-foreground" />
        </label>
        <Button variant="outline" aria-pressed={paused} onClick={toggle}>
          {paused ? <Play aria-hidden /> : <Pause aria-hidden />}{paused ? de.live.resume : de.live.pause}
        </Button>
      </div>

      <ul aria-label={de.live.sessionsLabel} className="flex flex-wrap gap-x-4 gap-y-2">
        {chips.map((s) => (
          <li key={s.sid} className="flex items-center gap-2 text-sm"><SessionLink sid={s.sid} text={shortSid(s.sid)} /><StateBadge state={s.state} /></li>
        ))}
      </ul>

      <p className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
        {de.live.sessionsNote(feed.sids.length, feed.total)}
        {feed.sids.length < feed.total ? <Button variant="outline" size="sm" onClick={feed.loadMore}>{de.live.loadMoreSessions}</Button> : null}
      </p>
      <p role="status" aria-live="polite" className="text-sm text-muted-foreground">{paused ? de.live.paused(pending) : de.live.matching(matching)}</p>
      {feed.error ? <Note>{de.live.loadError}</Note> : null}

      <Card>
        <CardContent>
          {feed.rows.length === 0 ? (
            <p className="grid min-h-24 place-items-center text-sm text-muted-foreground">{feed.loaded ? de.texts.noEvents : de.states.loading}</p>
          ) : (
            <Table label={de.live.tableLabel}>
              <TableHeader>
                <TableRow>
                  {Object.values(de.live.cols).map((c) => <TableHead key={c}>{c}</TableHead>)}
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((e) => (
                  <TableRow key={e.key}>
                    <TableCell className="whitespace-nowrap">{formatDateTime(e.ts)}</TableCell>
                    <TableCell className="whitespace-nowrap"><SessionLink sid={e.sid} /></TableCell>
                    <TableCell className="whitespace-nowrap"><SeqLink sid={e.sid} seq={e.seq} /></TableCell>
                    <TableCell className="min-w-44"><KindCell e={e} /></TableCell>
                    <TableCell className="min-w-[14ch] [overflow-wrap:anywhere]">{e.tool ? <ToolName name={e.tool} /> : <Dash />}</TableCell>
                    <TableCell className="[overflow-wrap:anywhere]"><OutcomeCell outcome={e.outcome} /></TableCell>
                    <TableCell className="min-w-56"><WhyCell e={e} /></TableCell>
                    <TableCell className="whitespace-nowrap"><LabelsCell e={e} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
      {matching > shown.length ? <Note>{de.live.more(matching - shown.length)}</Note> : null}
      <p className="text-xs text-muted-foreground">{de.live.reach}</p>
    </div>
  );
}
