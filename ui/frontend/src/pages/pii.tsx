// PII Detector: shows recent PII detection events from the audit log.
import { useEffect, useState, useCallback } from "react";
import { de } from "@/i18n/de";
import { getJson } from "@/lib/api";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { PageIntro } from "@/components/bits";
import type { Dashboard } from "@/hooks/use-dashboard";

interface PiiEvent {
  ts: number;
  session: string;
  tool: string;
  findings: { kind: string; redacted_match: string }[];
  action: string;
}

interface PiiEventsResponse {
  events: PiiEvent[];
}

function formatTs(ts: number): string {
  return new Date(ts * 1000).toLocaleString("en-GB", { hour12: false });
}

export function PiiPage({ d }: { d: Dashboard }) {
  const [data, setData] = useState<PiiEventsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  void d; // d is passed by convention but we fetch independently

  const load = useCallback(() => {
    void getJson("/api/v1/pii-events")
      .then((r) => {
        if (r && typeof r === "object") setData(r as PiiEventsResponse);
      })
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 15_000);
    return () => clearInterval(id);
  }, [load]);

  if (error) {
    return (
      <div className="flex flex-col gap-4">
        <p className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">{error}</p>
      </div>
    );
  }

  if (!data) return <CardSkeleton lines={6} />;

  const events = data.events ?? [];
  const blocked = events.filter((e) => e.action === "block").length;
  const logged = events.filter((e) => e.action === "log").length;
  const t = de.piiPage;

  return (
    <div className="flex flex-col gap-6">
      <PageIntro>{t.lead}</PageIntro>

      {/* Risk summary */}
      {events.length > 0 && (
        <div className="flex flex-wrap gap-4">
          <Card className="flex-1 min-w-[160px]">
            <CardContent className="flex flex-col gap-1 py-5">
              <span className="label-caps text-xs text-muted-foreground">{t.summaryBlocked}</span>
              <span className={`text-3xl font-bold tabular-nums ${blocked > 0 ? "text-bad" : ""}`}>{blocked}</span>
            </CardContent>
          </Card>
          <Card className="flex-1 min-w-[160px]">
            <CardContent className="flex flex-col gap-1 py-5">
              <span className="label-caps text-xs text-muted-foreground">{t.summaryLogged}</span>
              <span className="text-3xl font-bold tabular-nums">{logged}</span>
            </CardContent>
          </Card>
        </div>
      )}

      {events.length === 0 ? (
        <p className="grid min-h-24 place-items-center rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
          {t.empty}
        </p>
      ) : (
        <Card>
          <CardContent>
            <Table label={t.title}>
              <TableHeader>
                <TableRow>
                  <TableHead>{t.colTs}</TableHead>
                  <TableHead>{t.colSession}</TableHead>
                  <TableHead>{t.colTool}</TableHead>
                  <TableHead>{t.colKind}</TableHead>
                  <TableHead>{t.colAction}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {events.map((ev, i) => (
                  <TableRow key={i} className={ev.action === "block" ? "bg-bad-bg/40" : undefined}>
                    <TableCell className="tabular-nums text-xs">{formatTs(ev.ts)}</TableCell>
                    <TableCell><code className="text-xs">{ev.session}</code></TableCell>
                    <TableCell><code className="text-xs">{ev.tool}</code></TableCell>
                    <TableCell>
                      {ev.findings.map((f, j) => (
                        <span key={j} className="mr-1 rounded-sm bg-muted px-1 text-xs">{f.kind}</span>
                      ))}
                    </TableCell>
                    <TableCell>
                      <span className={`rounded-sm px-1 text-xs font-medium ${ev.action === "block" ? "bg-bad/20 text-bad" : "bg-muted text-muted-foreground"}`}>
                        {ev.action === "block" ? t.actionBlocked : t.actionLogged}
                      </span>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
