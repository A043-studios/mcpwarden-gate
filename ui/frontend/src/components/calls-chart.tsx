import { useId, useMemo, useState } from "react";
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { de } from "@/i18n/de";
import { formatBucketLabel, formatBucketTitle, formatInt } from "@/lib/format";
import type { Bucket, Stats } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { EmptyState } from "@/components/states";

const config: ChartConfig = {
  allowed: { label: de.calls.series.allowed, color: "var(--series-allowed)" },
  blocked: { label: de.calls.series.blocked, color: "var(--series-blocked)" },
  asked: { label: de.calls.series.asked, color: "var(--series-asked)" },
  other: { label: de.calls.series.other, color: "var(--series-other)" },
};
// colour is never the only carrier: each series also has its own line style and the legend below names it
const DASH: Record<string, string | undefined> = { allowed: undefined, blocked: undefined, asked: "6 3", other: "2 3" };
const WIDTH: Record<string, number> = { allowed: 1.5, blocked: 2.5, asked: 1.5, other: 1.5 };
const KEYS = ["allowed", "blocked", "asked", "other"] as const;

interface Props {
  stats: Stats | null;
  bucket: Bucket;
  onBucket(b: Bucket): void;
  coarsened: boolean;
}

export function CallsChart({ stats, bucket, onBucket, coarsened }: Props) {
  const [table, setTable] = useState(false);
  const tableId = useId();
  const effective = stats?.range.bucket ?? bucket;
  const data = useMemo(
    () => (stats?.series ?? []).map((p) => ({ t: p.t, allowed: p.allowed, blocked: p.blocked, asked: p.asked, other: p.unknown + p.failed })),
    [stats],
  );
  const totals = useMemo(() => KEYS.map((k) => [k, data.reduce((n, d) => n + d[k], 0)] as const), [data]);
  const empty = data.length === 0 || data.every((d) => KEYS.every((k) => d[k] === 0));

  return (
    <Card className="h-full">
      <CardHeader className="flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <CardTitle>{de.calls.title}</CardTitle>
          <CardDescription>{de.calls.description}</CardDescription>
        </div>
        <ToggleGroup type="single" value={effective} onValueChange={(v) => { if (v === "hour" || v === "day" || v === "week") onBucket(v); }} aria-label={de.calls.bucketLabel}>
          <ToggleGroupItem value="hour">{de.calls.buckets.hour}</ToggleGroupItem>
          <ToggleGroupItem value="day">{de.calls.buckets.day}</ToggleGroupItem>
          <ToggleGroupItem value="week">{de.calls.buckets.week}</ToggleGroupItem>
        </ToggleGroup>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {coarsened ? <p className="text-xs text-warn">{de.calls.coarsened}</p> : null}
        {empty ? (
          <EmptyState>{de.calls.empty}</EmptyState>
        ) : (
          <>
            <div role="group" aria-label={de.calls.chartLabel(data.length)}>
              <ChartContainer config={config} className="aspect-auto h-64 w-full" minHeight={256}>
                <AreaChart data={data} accessibilityLayer margin={{ left: 0, right: 8, top: 8, bottom: 0 }}>
                  <CartesianGrid vertical={false} />
                  <XAxis dataKey="t" tickLine={false} axisLine={false} tickMargin={8} minTickGap={28} tickFormatter={(v: number) => formatBucketLabel(v, effective)} />
                  <YAxis tickLine={false} axisLine={false} width={36} allowDecimals={false} tickFormatter={(v: number) => formatInt(v)} />
                  <ChartTooltip
                    cursor={{ stroke: "var(--border)" }}
                    content={<ChartTooltipContent labelFormatter={(_l, payload) => formatBucketTitle(Number(payload[0]?.payload?.t), effective)} />}
                  />
                  {KEYS.map((k) => (
                    <Area key={k} type="monotone" dataKey={k} name={de.calls.series[k]} stackId="calls" stroke={`var(--color-${k})`} strokeWidth={WIDTH[k]} strokeDasharray={DASH[k]} fill={`var(--color-${k})`} fillOpacity={k === "allowed" ? 0.18 : 0.3} isAnimationActive={false} />
                  ))}
                </AreaChart>
              </ChartContainer>
            </div>
            <ul className="flex flex-wrap gap-x-5 gap-y-1 text-xs" aria-label="Legende">
              {totals.map(([k, n]) => (
                <li key={k} className="flex items-center gap-1.5">
                  <svg aria-hidden width="18" height="8" viewBox="0 0 18 8"><line x1="0" y1="4" x2="18" y2="4" stroke={`var(--series-${k === "other" ? "other" : k})`} strokeWidth={WIDTH[k]} strokeDasharray={DASH[k]} /></svg>
                  <span>{de.calls.series[k]}</span>
                  <span className="tabular-nums text-muted-foreground">{formatInt(n)}</span>
                </li>
              ))}
            </ul>
            <div>
              <Button variant="outline" size="sm" aria-expanded={table} aria-controls={tableId} onClick={() => setTable((v) => !v)}>
                {table ? de.calls.hideTable : de.calls.showTable}
              </Button>
              {table ? (
                <div id={tableId} className="mt-3 max-h-72 overflow-y-auto">
                  <Table label={de.calls.tableCaption}>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{de.calls.colTime}</TableHead>
                        {KEYS.map((k) => <TableHead key={k} className="text-right">{de.calls.series[k]}</TableHead>)}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.map((d) => (
                        <TableRow key={d.t}>
                          <TableCell>{formatBucketTitle(d.t, effective)}</TableCell>
                          {KEYS.map((k) => <TableCell key={k} className="text-right">{formatInt(d[k])}</TableCell>)}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              ) : null}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
