import { useMemo } from "react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { CallsChart } from "@/components/calls-chart";
import { ChainBanner } from "@/components/chain-banner";
import { ControlsDonut } from "@/components/controls-donut";
import { HostsCard } from "@/components/hosts-card";
import { KpiCards } from "@/components/kpi-cards";
import { LabelHistory } from "@/components/label-history";
import { LimitsNote } from "@/components/limits-note";
import { SessionsTable } from "@/components/sessions-table";
import { CardSkeleton, ErrorNotice, InfoNotice } from "@/components/states";
import { ToolsChart } from "@/components/tools-chart";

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

  // the model could not be read at all: nothing of it (not even a chain status) is shown
  if (d.modelError && !model) {
    return <ErrorNotice failure={d.modelError} onRetry={d.reload} />;
  }

  const statsMissing = d.statsError?.status === 404;
  const loadingFirst = d.statsLoading && !stats && !d.statsError;
  const logEmpty = !!model && model.summary.sessions === 0;

  return (
    <div className="flex flex-col gap-4">
      {model ? <ChainBanner model={model} readErrors={d.readErrors} /> : <CardSkeleton lines={1} />}
      {d.modelError ? <ErrorNotice failure={d.modelError} onRetry={d.reload} /> : null}
      {logEmpty ? <InfoNotice>{de.states.emptyLog}</InfoNotice> : null}
      {d.statsError ? <ErrorNotice failure={d.statsError} missing={statsMissing} onRetry={statsMissing ? undefined : d.reload} /> : null}

      <section aria-label={de.pages.overview} className="flex flex-col gap-4" aria-busy={d.statsLoading}>
        <KpiCards stats={stats} model={model} />

        {loadingFirst ? (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
            <CardSkeleton className="lg:col-span-2" lines={5} />
            <CardSkeleton lines={5} />
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
            <div className="lg:col-span-2"><CallsChart stats={stats} bucket={d.bucket} onBucket={d.setBucket} coarsened={stats?.truncated.bucket_coarsened === true || (stats !== null && stats.range.bucket !== d.bucket)} /></div>
            <ControlsDonut stats={stats} />
            <div className="lg:col-span-2"><ToolsChart stats={stats} /></div>
            <HostsCard stats={stats} />
          </div>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3 [&>*]:min-w-0">
          <LabelHistory sessions={sessions} />
          <div className="lg:col-span-2">
            {model ? <SessionsTable sessions={sessions} total={sessions.length} /> : <CardSkeleton lines={4} />}
          </div>
        </div>
      </section>

      <LimitsNote />
    </div>
  );
}
