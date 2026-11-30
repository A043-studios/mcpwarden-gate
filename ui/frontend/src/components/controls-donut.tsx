import { useMemo } from "react";
import { Pie, PieChart } from "recharts";
import { de } from "@/i18n/de";
import { formatInt, formatQuota } from "@/lib/format";
import type { Stats } from "@/lib/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { EmptyState } from "@/components/states";

const COLORS = ["var(--chart-1)", "var(--chart-2)", "var(--chart-3)", "var(--chart-4)", "var(--chart-5)"];
const MAX_SLICES = 8;

export function ControlsDonut({ stats }: { stats: Stats | null }) {
  const rows = useMemo(() => {
    const all = (stats?.by_control ?? []).filter((c) => c.count > 0).sort((a, b) => b.count - a.count);
    const head = all.slice(0, MAX_SLICES);
    const rest = all.slice(MAX_SLICES).reduce((n, c) => n + c.count, 0);
    return rest > 0 ? [...head, { control: de.controls.more, count: rest }] : head;
  }, [stats]);
  const total = rows.reduce((n, r) => n + r.count, 0);
  // Pie reads "fill" from each datum. Slices are told apart by the list (name and number) and by thin card-coloured gaps
  const data = rows.map((r, i) => ({ name: r.control, count: r.count, fill: COLORS[i % COLORS.length] ?? "var(--chart-3)" }));
  const config = useMemo<ChartConfig>(() => ({ count: { label: de.controls.total } }), []);

  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{de.controls.title}</CardTitle>
        <CardDescription>{de.controls.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {total === 0 ? (
          <EmptyState>{de.controls.empty}</EmptyState>
        ) : (
          <>
            <div role="group" aria-label={de.controls.chartLabel(rows.length)} className="relative">
              <ChartContainer config={config} className="mx-auto aspect-square h-44 w-44" minHeight={176}>
                <PieChart>
                  <ChartTooltip content={<ChartTooltipContent hideLabel nameKey="name" />} />
                  <Pie data={data} dataKey="count" nameKey="name" innerRadius="62%" outerRadius="100%" stroke="var(--card)" strokeWidth={2} paddingAngle={1} isAnimationActive={false} />
                </PieChart>
              </ChartContainer>
              <div aria-hidden className="pointer-events-none absolute inset-0 grid place-items-center text-center">
                <div>
                  <p className="text-2xl font-semibold tabular-nums">{formatInt(total)}</p>
                  <p className="text-xs text-muted-foreground">{de.controls.total}</p>
                </div>
              </div>
            </div>
            <ul className="flex flex-col gap-1.5 text-sm" aria-label="Legende">
              {data.map((d) => (
                <li key={d.name} className="flex items-center gap-2">
                  <span aria-hidden className="size-2.5 shrink-0 rounded-[2px] bg-(--swatch)" style={{ "--swatch": d.fill } as React.CSSProperties} />
                  <code className="block min-w-0 flex-1 truncate" title={d.name}>{d.name === "" ? de.common.empty : d.name}</code>
                  <span className="tabular-nums">{de.controls.share(formatInt(d.count), formatQuota(d.count, total))}</span>
                </li>
              ))}
            </ul>
          </>
        )}
      </CardContent>
    </Card>
  );
}
