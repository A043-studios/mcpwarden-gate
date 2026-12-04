import { useMemo } from "react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import type { SessionRow } from "@/lib/types";

const COST_PER_CALL = 0.013; // USD estimate per allowed tool call (Sonnet 4.6 ~2k input + 500 output)

function formatCost(usd: number): string {
  if (usd < 0.01) return `< $0.01`;
  return `$${usd.toFixed(2)}`;
}

interface Props {
  sessions: SessionRow[];
}

export function CostCard({ sessions }: Props) {
  const rows = useMemo(() => {
    return sessions
      .map((s) => ({ sid: s.sid, calls: s.calls, cost: s.calls * COST_PER_CALL }))
      .sort((a, b) => b.calls - a.calls)
      .slice(0, 5);
  }, [sessions]);

  const total = sessions.reduce((sum, s) => sum + s.calls * COST_PER_CALL, 0);
  const totalCalls = sessions.reduce((s, r) => s + r.calls, 0);

  if (sessions.length === 0) return null;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <span aria-hidden="true">💰</span> Kosten-Schätzung
          <span className="ml-auto text-xs text-muted-foreground font-normal">≈ $0.013 pro Tool-Call</span>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="text-2xl font-bold tabular-nums">{formatCost(total)}</div>
        <p className="text-xs text-muted-foreground mb-3">
          {sessions.length} Sessions · {totalCalls} Calls
        </p>
        <div className="space-y-1">
          {rows.map((r) => (
            <div key={r.sid} className="flex items-center gap-2 text-xs">
              <span className="font-mono text-muted-foreground w-16 truncate">{r.sid}</span>
              <div className="flex-1 h-1.5 bg-muted rounded-full overflow-hidden">
                <div
                  className="h-full bg-primary rounded-full"
                  style={{ width: `${Math.min(100, (r.calls / (rows[0]?.calls || 1)) * 100)}%` }}
                />
              </div>
              <span className="tabular-nums w-12 text-right">{formatCost(r.calls * COST_PER_CALL)}</span>
            </div>
          ))}
        </div>
        <p className="text-[10px] text-muted-foreground mt-2">
          Schätzung. Token-Counts nicht in MCP-Logs verfügbar.
        </p>
      </CardContent>
    </Card>
  );
}
