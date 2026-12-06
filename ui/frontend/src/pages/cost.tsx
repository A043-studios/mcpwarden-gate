// Cost Tracking: token usage and estimated API cost per session and tool.
import { useEffect, useState, useCallback } from "react";
import { de } from "@/i18n/de";
import { getJson } from "@/lib/api";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { PageIntro } from "@/components/bits";

interface PerTool {
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
}

interface PerSession {
  total_cost_usd: number;
  total_tokens: number;
}

interface CostData {
  total_cost_usd: number;
  total_tokens: number;
  per_tool: Record<string, PerTool>;
  per_session: Record<string, PerSession>;
}

function formatUsd(v: number): string {
  return `$${v.toFixed(4)}`;
}

function formatInt(v: number): string {
  return v.toLocaleString("en-US");
}

export function CostPage() {
  const [data, setData] = useState<CostData | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    void getJson("/api/v1/cost")
      .then((r) => {
        if (r && typeof r === "object") setData(r as CostData);
      })
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 10_000);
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

  const tools = Object.entries(data.per_tool).sort((a, b) => b[1].cost_usd - a[1].cost_usd);
  const sessions = Object.entries(data.per_session).sort((a, b) => b[1].total_cost_usd - a[1].total_cost_usd);

  return (
    <div className="flex flex-col gap-6">
      <PageIntro>{de.costPage.intro}</PageIntro>

      {/* Total */}
      <div className="flex flex-wrap gap-4">
        <Card className="flex-1 min-w-[180px]">
          <CardContent className="flex flex-col gap-1 py-5">
            <span className="label-caps text-xs text-muted-foreground">{de.costPage.totalCost}</span>
            <span className="text-3xl font-bold tabular-nums">{formatUsd(data.total_cost_usd)}</span>
          </CardContent>
        </Card>
        <Card className="flex-1 min-w-[180px]">
          <CardContent className="flex flex-col gap-1 py-5">
            <span className="label-caps text-xs text-muted-foreground">{de.costPage.totalTokens}</span>
            <span className="text-3xl font-bold tabular-nums">{formatInt(data.total_tokens)}</span>
          </CardContent>
        </Card>
      </div>

      {/* Per-tool table */}
      {tools.length > 0 && (
        <section aria-labelledby="cost-tool-h" className="flex flex-col gap-2">
          <h2 id="cost-tool-h" className="label-caps text-[15px] font-bold">{de.costPage.perTool}</h2>
          <Card>
            <CardContent>
              <Table label={de.costPage.perTool}>
                <TableHeader>
                  <TableRow>
                    <TableHead>{de.costPage.cols.tool}</TableHead>
                    <TableHead className="text-right">{de.costPage.cols.inputTokens}</TableHead>
                    <TableHead className="text-right">{de.costPage.cols.outputTokens}</TableHead>
                    <TableHead className="text-right">{de.costPage.cols.cost}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {tools.map(([tool, t]) => (
                    <TableRow key={tool}>
                      <TableCell><code>{tool}</code></TableCell>
                      <TableCell className="text-right tabular-nums">{formatInt(t.input_tokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{formatInt(t.output_tokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{formatUsd(t.cost_usd)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </section>
      )}

      {/* Per-session table */}
      {sessions.length > 0 && (
        <section aria-labelledby="cost-session-h" className="flex flex-col gap-2">
          <h2 id="cost-session-h" className="label-caps text-[15px] font-bold">{de.costPage.perSession}</h2>
          <Card>
            <CardContent>
              <Table label={de.costPage.perSession}>
                <TableHeader>
                  <TableRow>
                    <TableHead>{de.costPage.cols.session}</TableHead>
                    <TableHead className="text-right">{de.costPage.cols.tokens}</TableHead>
                    <TableHead className="text-right">{de.costPage.cols.cost}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sessions.map(([sid, s]) => (
                    <TableRow key={sid}>
                      <TableCell><code>{sid}</code></TableCell>
                      <TableCell className="text-right tabular-nums">{formatInt(s.total_tokens)}</TableCell>
                      <TableCell className="text-right tabular-nums">{formatUsd(s.total_cost_usd)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </section>
      )}

      {tools.length === 0 && sessions.length === 0 && (
        <p className="text-sm text-muted-foreground">{de.costPage.empty}</p>
      )}
    </div>
  );
}
