import { CircleDot, CircleOff, Clock3 } from "lucide-react";
import { de } from "@/i18n/de";
import { formatDateTime, formatInt, shortSid } from "@/lib/format";
import { sessionHref, validSid } from "@/lib/safe-href";
import type { SessionRow } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState } from "@/components/states";
import { StripKey, stripState } from "@/components/label-strip";

const MAX_ROWS = 10;

function StateBadge({ state }: { state: string }) {
  const known = state === "ended" || state === "open" || state === "stale";
  const text = known ? de.sessions.state[state] : de.sessions.state.unknown;
  const hint = known ? de.sessions.stateHint[state] : undefined;
  const Icon = state === "open" ? CircleDot : state === "stale" ? Clock3 : CircleOff;
  return <Badge variant={state === "stale" ? "warn" : "muted"} title={hint}><Icon aria-hidden />{text}</Badge>;
}

function EndLabels({ labels }: { labels: string[] | null | undefined }) {
  if (labels === null || labels === undefined) return <span className="text-muted-foreground">{de.sessions.noLabels}</span>;
  if (labels.length === 0) return <span className="text-muted-foreground">{de.sessions.none}</span>;
  const s = stripState(labels.includes("U") && labels.includes("D") ? "UD" : labels.includes("U") ? "U" : labels.includes("D") ? "D" : "other");
  return (
    <span className="flex items-center gap-1.5">
      <StripKey state={s} />
      <code>{labels.join(", ")}</code>
    </span>
  );
}

export function SessionsTable({ sessions, total }: { sessions: SessionRow[]; total: number }) {
  const rows = sessions.slice(0, MAX_ROWS);
  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{de.sessions.title}</CardTitle>
        <CardDescription>{de.sessions.description}</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyState>{de.sessions.empty}</EmptyState>
        ) : (
          <>
            <Table label={de.sessions.caption}>
              <TableHeader>
                <TableRow>
                  <TableHead>{de.sessions.cols.start}</TableHead>
                  <TableHead>{de.sessions.cols.profile}</TableHead>
                  <TableHead className="text-right">{de.sessions.cols.calls}</TableHead>
                  <TableHead className="text-right">{de.sessions.cols.blocked}</TableHead>
                  <TableHead className="text-right">{de.sessions.cols.granted}</TableHead>
                  <TableHead>{de.sessions.cols.labels}</TableHead>
                  <TableHead>{de.sessions.cols.state}</TableHead>
                  <TableHead><span className="sr-only">{de.sessions.open}</span></TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((s) => (
                  <TableRow key={s.sid}>
                    <TableCell className="whitespace-nowrap">{formatDateTime(s.start_ts)}</TableCell>
                    <TableCell className="max-w-40">{s.profile ? <span className="block truncate" title={s.profile}>{s.profile}</span> : de.sessions.noProfile}</TableCell>
                    <TableCell className="text-right">{formatInt(s.calls)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.blocked)}</TableCell>
                    <TableCell className="text-right">{formatInt(s.granted)}</TableCell>
                    <TableCell><EndLabels labels={s.labels_end} /></TableCell>
                    <TableCell><StateBadge state={s.state} /></TableCell>
                    <TableCell className="whitespace-nowrap text-right">
                      {validSid(s.sid) ? (
                        <a href={sessionHref(s.sid)} className="whitespace-nowrap rounded-sm text-sm font-bold underline underline-offset-4 hover:bg-accent">
                          {de.sessions.open}<span className="sr-only"> {shortSid(s.sid)}</span>
                        </a>
                      ) : null}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {total > rows.length ? <p className="mt-2 text-xs text-muted-foreground">{de.sessions.more(total - rows.length)}</p> : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
