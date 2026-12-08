import { useMemo } from "react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { de } from "@/i18n/de";
import { ellipsize, formatInt } from "@/lib/format";
import type { Stats } from "@/lib/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState } from "@/components/states";

const config: ChartConfig = {
  rest: { label: de.tools.rest, color: "var(--series-allowed)" },
  blocked: { label: de.tools.blocked, color: "var(--series-blocked)" },
};
const SHOWN = 10;
const ROW_PX = 30;

export function ToolsChart({ stats }: { stats: Stats | null }) {
  const tools = useMemo(() => (stats?.tools ?? []).filter((t) => t.calls > 0), [stats]);
  const data = useMemo(() => tools.slice(0, SHOWN).map((t) => ({ tool: t.tool, short: ellipsize(t.tool, 26), rest: Math.max(0, t.calls - t.blocked), blocked: t.blocked })), [tools]);
  const height = Math.max(120, data.length * ROW_PX + 40);

  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{de.tools.title}</CardTitle>
        <CardDescription>{de.tools.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {tools.length === 0 ? (
          <EmptyState>{de.tools.empty}</EmptyState>
        ) : (
          <>
            <div role="group" aria-label={de.tools.chartLabel(data.length)}>
              <ChartContainer config={config} className="aspect-auto w-full" minHeight={120} style={{ height }}>
                <BarChart aria-label={de.tools.chartLabel(data.length)} data={data} layout="vertical" accessibilityLayer margin={{ left: 0, right: 12, top: 0, bottom: 0 }} barCategoryGap={6}>
                  <CartesianGrid horizontal={false} />
                  <XAxis type="number" tickLine={false} axisLine={false} allowDecimals={false} tickFormatter={(v: number) => formatInt(v)} />
                  <YAxis type="category" dataKey="short" tickLine={false} axisLine={false} width={150} interval={0} />
                  <ChartTooltip cursor={{ fill: "var(--muted)" }} content={<ChartTooltipContent labelFormatter={(_l, payload) => String(payload[0]?.payload?.tool ?? "")} />} />
                  <Bar dataKey="rest" name={de.tools.rest} stackId="t" fill="var(--color-rest)" fillOpacity={0.85} radius={[0, 0, 0, 0]} isAnimationActive={false} />
                  <Bar dataKey="blocked" name={de.tools.blocked} stackId="t" fill="var(--color-blocked)" radius={[0, 4, 4, 0]} isAnimationActive={false} />
                </BarChart>
              </ChartContainer>
            </div>
            <details>
              <summary className="cursor-pointer rounded-sm text-xs font-medium text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring">{de.calls.showTable}</summary>
              <div className="mt-2 max-h-72 overflow-y-auto">
                <Table label={de.tools.tableCaption}>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{de.tools.colTool}</TableHead>
                      <TableHead className="text-right">{de.tools.calls}</TableHead>
                      <TableHead className="text-right">{de.tools.blocked}</TableHead>
                      <TableHead className="text-right">{de.tools.asked}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {tools.map((t, i) => (
                      <TableRow key={`${i}:${t.tool}`}>
                        <TableCell><code>{t.tool}</code></TableCell>
                        <TableCell className="text-right">{formatInt(t.calls)}</TableCell>
                        <TableCell className="text-right">{formatInt(t.blocked)}</TableCell>
                        <TableCell className="text-right">{formatInt(t.asked)}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </details>
          </>
        )}
      </CardContent>
    </Card>
  );
}
