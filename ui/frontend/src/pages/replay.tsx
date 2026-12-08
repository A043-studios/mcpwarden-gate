// Replay & simulation: re-evaluate historical tool calls against the current policy.
import { useCallback, useEffect, useState } from "react";
import { de } from "@/i18n/de";
import { getJson } from "@/lib/api";
import { serversPost } from "@/lib/manage";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Button } from "@/components/ui/button";
import { CardSkeleton } from "@/components/states";
import { PageIntro } from "@/components/bits";
import type { Dashboard } from "@/hooks/use-dashboard";

interface ReplayResult {
  tool: string;
  original_decision: string;
  replay_decision: string;
  changed: boolean;
  controls_triggered: string[];
  ts?: number;
  session?: string;
}

interface ReplayResponse {
  results: ReplayResult[];
  total: number;
}

interface ReplaySummary {
  total: number;
  changed: number;
  would_block: number;
  would_allow: number;
}

function formatTs(ts: number | undefined): string {
  if (!ts) return "—";
  return new Date(ts * 1000).toLocaleString("en-GB", { hour12: false });
}

const LIMITS = [50, 100, 200, 500] as const;
type Limit = (typeof LIMITS)[number];

export function ReplayPage({ d }: { d: Dashboard }) {
  const [limit, setLimit] = useState<Limit>(200);
  const [running, setRunning] = useState(false);
  const [data, setData] = useState<ReplayResponse | null>(null);
  const [summary, setSummary] = useState<ReplaySummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showChangedOnly, setShowChangedOnly] = useState(false);

  void d; // d passed by convention

  const loadSummary = useCallback(() => {
    void getJson("/api/v1/replay/summary")
      .then((r) => {
        if (r && typeof r === "object") setSummary(r as ReplaySummary);
      })
      .catch(() => {/* summary is optional — ignore errors */});
  }, []);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  const runReplay = useCallback(async () => {
    setRunning(true);
    setError(null);
    try {
      const r = await serversPost("/api/v1/replay", { limit }) as ReplayResponse;
      setData(r);
      // refresh summary after run
      loadSummary();
    } catch (e) {
      setError(String(e));
    } finally {
      setRunning(false);
    }
  }, [limit, loadSummary]);

  const t = de.replayPage;

  const rows = data
    ? showChangedOnly
      ? data.results.filter((r) => r.changed)
      : data.results
    : [];

  const changedCount = data ? data.results.filter((r) => r.changed).length : 0;

  return (
    <div className="flex flex-col gap-6">
      <PageIntro>{t.lead}</PageIntro>

      {/* Controls */}
      <div className="flex flex-wrap items-center gap-3">
        <Button onClick={runReplay} disabled={running}>
          {running ? "…" : t.runButton}
        </Button>
        <label className="flex items-center gap-2 text-sm text-muted-foreground">
          {t.limitLabel}
          <select
            className="rounded border border-input bg-background px-2 py-1 text-sm"
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value) as Limit)}
          >
            {LIMITS.map((l) => (
              <option key={l} value={l}>{l}</option>
            ))}
          </select>
        </label>
        {data && (
          <span className="text-sm text-muted-foreground">
            {t.statusLine(data.total, changedCount)}
          </span>
        )}
      </div>

      {error && (
        <p className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">
          {error}
        </p>
      )}

      {/* Summary cards */}
      {(summary || data) && (
        <div className="flex flex-wrap gap-4">
          {[
            { label: t.summaryTotal, value: summary?.total ?? data?.total ?? 0 },
            { label: t.summaryAllow, value: summary?.would_allow ?? 0 },
            { label: t.summaryBlock, value: summary?.would_block ?? 0, bad: (summary?.would_block ?? 0) > 0 },
            { label: t.summaryChanged, value: summary?.changed ?? changedCount, warn: (summary?.changed ?? changedCount) > 0 },
          ].map(({ label, value, bad, warn }) => (
            <Card key={label} className="flex-1 min-w-[140px]">
              <CardContent className="flex flex-col gap-1 py-5">
                <span className="label-caps text-xs text-muted-foreground">{label}</span>
                <span className={`text-3xl font-bold tabular-nums ${bad ? "text-bad" : warn ? "text-warn" : ""}`}>
                  {value}
                </span>
              </CardContent>
            </Card>
          ))}
        </div>
      )}

      {/* Results table */}
      {!data && !running && (
        <p className="grid min-h-24 place-items-center rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
          {t.empty}
        </p>
      )}
      {running && <CardSkeleton lines={6} />}
      {data && rows.length > 0 && (
        <Card>
          <CardContent>
            <div className="mb-3 flex items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-sm text-muted-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={showChangedOnly}
                  onChange={(e) => setShowChangedOnly(e.target.checked)}
                  className="accent-primary"
                />
                {t.showChangedOnly}
              </label>
            </div>
            <Table label={t.title}>
              <TableHeader>
                <TableRow>
                  <TableHead>{t.colTs}</TableHead>
                  <TableHead>{t.colTool}</TableHead>
                  <TableHead>{t.colSession}</TableHead>
                  <TableHead>{t.colOriginal}</TableHead>
                  <TableHead>{t.colReplay}</TableHead>
                  <TableHead>{t.colChanged}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((r, i) => (
                  <TableRow
                    key={i}
                    className={r.changed ? "bg-warn-bg/40" : undefined}
                  >
                    <TableCell className="tabular-nums text-xs">{formatTs(r.ts)}</TableCell>
                    <TableCell><code className="text-xs">{r.tool}</code></TableCell>
                    <TableCell><code className="text-xs">{r.session ? r.session.slice(0, 8) : "—"}</code></TableCell>
                    <TableCell>
                      <span className={`rounded-sm px-1 text-xs font-medium ${
                        r.original_decision === "allow"
                          ? "bg-ok/20 text-ok"
                          : r.original_decision === "deny"
                          ? "bg-bad/20 text-bad"
                          : "bg-muted text-muted-foreground"
                      }`}>
                        {r.original_decision}
                      </span>
                    </TableCell>
                    <TableCell>
                      <span className={`rounded-sm px-1 text-xs font-medium ${
                        r.replay_decision === "allow"
                          ? "bg-ok/20 text-ok"
                          : r.replay_decision === "deny"
                          ? "bg-bad/20 text-bad"
                          : "bg-muted text-muted-foreground"
                      }`}>
                        {r.replay_decision}
                      </span>
                    </TableCell>
                    <TableCell>
                      {r.changed ? (
                        <span className="rounded-sm bg-warn/20 px-1 text-xs font-medium text-warn">✓</span>
                      ) : (
                        <span className="text-xs text-muted-foreground">—</span>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}
      {data && rows.length === 0 && !running && (
        <p className="grid min-h-24 place-items-center rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
          {t.empty}
        </p>
      )}
    </div>
  );
}
