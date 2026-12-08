import { useEffect, useMemo, useRef, useState } from "react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { CallsChart } from "@/components/calls-chart";
import { ControlsDonut } from "@/components/controls-donut";
import { HostsCard } from "@/components/hosts-card";
import { KpiCards } from "@/components/kpi-cards";
import { StatsNotes } from "@/components/stats-notes";
import { LabelHistory } from "@/components/label-history";
import { SessionsTable } from "@/components/sessions-table";
import { CardSkeleton, ErrorNotice } from "@/components/states";
import { ToolsChart } from "@/components/tools-chart";
import { ClientsCard } from "@/components/clients-card";
import { FlowDiagram } from "@/components/flow-diagram";
import { CostCard } from "@/components/cost-card";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

/** The overview. The chain status, the error of the model and "what this dashboard does not prove" belong to the frame
 * (App.tsx) and stand on every page. */
export function OverviewPage({ d }: { d: Dashboard }) {
  const { model, stats, resolved, profile } = d;

  const sessions = useMemo(() => {
    const list = (model?.sessions ?? []).filter((s) => {
      if (profile && s.profile !== profile) return false;
      const t = s.start_ts;
      return t === null || (t >= resolved.from && t < resolved.to);
    });
    return list.slice().sort((a, b) => (b.start_ts ?? 0) - (a.start_ts ?? 0));
  }, [model, resolved, profile]);

  const servers = useMemo(() => {
    if (!stats?.tools) return [];
    const names = stats.tools.map((t) => t.tool.split(".")[0]).filter((n): n is string => Boolean(n));
    return [...new Set(names)].slice(0, 8);
  }, [stats]);

  const [lastEvent, setLastEvent] = useState<{ tool: string; outcome: string } | null>(null);
  const prevCalls = useRef(0);
  useEffect(() => {
    const c = d.model?.summary.calls ?? 0;
    if (c > prevCalls.current) {
      setLastEvent({ tool: "unknown", outcome: "call_allowed" });
    }
    prevCalls.current = c;
  }, [d.model?.summary.calls]);

  const statsMissing = d.statsError?.status === 404;
  const loadingFirst = d.statsLoading && !stats && !d.statsError;

  return (
    <div className="flex flex-col gap-4">
      {d.statsError ? <ErrorNotice failure={d.statsError} missing={statsMissing} onRetry={statsMissing ? undefined : d.reload} /> : null}

      <section aria-label={de.pages.overview} className="flex flex-col gap-4" aria-busy={d.statsLoading}>
        <KpiCards stats={stats} model={model} />
        <StatsNotes stats={stats} />

        {servers.length > 0 && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
            <Card aria-label={de.overview.flowTitle} className="lg:col-span-2">
              <CardHeader><CardTitle className="text-sm">{de.overview.flowTitle}</CardTitle></CardHeader>
              <CardContent className="p-2">
                <FlowDiagram servers={servers} stats={stats} recentEvent={lastEvent} />
              </CardContent>
            </Card>
            <CostCard sessions={sessions} />
          </div>
        )}

        {loadingFirst ? (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
            <CardSkeleton className="lg:col-span-2" lines={5} />
            <CardSkeleton lines={5} />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
            <div className="lg:col-span-2"><CallsChart stats={stats} bucket={d.bucket} onBucket={d.setBucket} coarsened={Number(stats?.truncated.bucket_coarsened ?? 0) > 0 || (stats !== null && stats.range.bucket !== d.bucket)} /></div>
            <ControlsDonut stats={stats} />
            <div className="lg:col-span-2"><ToolsChart stats={stats} /></div>
            <HostsCard stats={stats} />
            <div className="lg:col-span-3"><ClientsCard stats={stats} /></div>
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
          <div className="lg:col-span-3">
            {model ? <SessionsTable sessions={sessions} total={sessions.length} /> : <CardSkeleton lines={4} />}
          </div>
          <div className="lg:col-span-3"><LabelHistory sessions={sessions} /></div>
        </div>
      </section>
    </div>
  );
}
