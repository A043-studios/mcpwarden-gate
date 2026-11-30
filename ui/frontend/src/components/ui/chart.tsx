// shadcn/ui chart (Recharts wrapper), adapted for the strict CSP.
// CHANGE against the shadcn source: the original ChartStyle renders a <style> element whose text is set as raw HTML
// to define --color-<key> variables. Under style-src 'self' that is blocked (and our lint forbids it). Here the
// variables are set on the container element through the style object model (el.style.setProperty), which the
// CSP allows. Colours are CSS variables (var(--series-...)), so the theme needs no per-theme branch.
import * as React from "react";
import * as RechartsPrimitive from "recharts";
import { own } from "@/lib/own";
import { cn } from "@/lib/utils";

export type ChartConfig = Record<string, { label?: React.ReactNode; color?: string; icon?: React.ComponentType }>;

type ChartContextProps = { config: ChartConfig };
const ChartContext = React.createContext<ChartContextProps | null>(null);

function useChart(): ChartContextProps {
  const context = React.useContext(ChartContext);
  if (!context) throw new Error("useChart must be used within a <ChartContainer />");
  return context;
}

type ContainerProps = Omit<React.ComponentProps<"div">, "children"> & {
  config: ChartConfig;
  children: React.ComponentProps<typeof RechartsPrimitive.ResponsiveContainer>["children"];
  minHeight?: number;
};

function ChartContainer({ id, className, children, config, minHeight = 200, ...props }: ContainerProps) {
  const uniqueId = React.useId();
  const chartId = `chart-${id ?? uniqueId.replace(/:/g, "")}`;
  const ref = React.useRef<HTMLDivElement>(null);

  React.useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    for (const [key, item] of Object.entries(config)) {
      if (item.color) el.style.setProperty(`--color-${key}`, item.color);
    }
  }, [config]);

  return (
    <ChartContext.Provider value={{ config }}>
      <div
        ref={ref}
        data-slot="chart"
        data-chart={chartId}
        className={cn(
          "flex aspect-video justify-center text-xs [&_.recharts-cartesian-axis-tick_text]:fill-muted-foreground [&_.recharts-cartesian-grid_line[stroke='#ccc']]:stroke-border [&_.recharts-curve.recharts-tooltip-cursor]:stroke-border [&_.recharts-dot[stroke='#fff']]:stroke-transparent [&_.recharts-layer]:outline-hidden [&_.recharts-rectangle.recharts-tooltip-cursor]:fill-muted [&_.recharts-sector]:outline-hidden [&_.recharts-sector[stroke='#fff']]:stroke-transparent [&_.recharts-surface]:outline-hidden",
          className,
        )}
        {...props}
      >
        <RechartsPrimitive.ResponsiveContainer minHeight={minHeight} initialDimension={{ width: 320, height: minHeight }}>
          {children}
        </RechartsPrimitive.ResponsiveContainer>
      </div>
    </ChartContext.Provider>
  );
}

const ChartTooltip = RechartsPrimitive.Tooltip;

type TooltipItem = {
  type?: string;
  name?: string | number;
  dataKey?: string | number | ((o: never) => unknown);
  value?: unknown;
  color?: string;
  payload?: Record<string, unknown>;
};

interface TooltipContentProps {
  active?: boolean;
  payload?: TooltipItem[];
  label?: unknown;
  className?: string;
  labelFormatter?: (label: unknown, payload: TooltipItem[]) => React.ReactNode;
  valueFormatter?: (value: number, item: TooltipItem) => string;
  hideLabel?: boolean;
  nameKey?: string;
}

function ChartTooltipContent({ active, payload, label, className, labelFormatter, valueFormatter, hideLabel = false, nameKey }: TooltipContentProps) {
  const { config } = useChart();
  if (!active || !payload?.length) return null;

  const first = payload[0];
  const labelNode = hideLabel
    ? null
    : labelFormatter
      ? labelFormatter(label, payload)
      : typeof label === "string" || typeof label === "number"
        ? String(label)
        : (first?.name ?? null);

  return (
    <div className={cn("grid min-w-[9rem] items-start gap-1.5 rounded-lg border border-border bg-card px-2.5 py-1.5 text-xs text-card-foreground shadow-md", className)}>
      {labelNode ? <div className="font-medium">{labelNode}</div> : null}
      <div className="grid gap-1.5">
        {payload
          .filter((item) => item.type !== "none")
          .map((item, index) => {
            const key = String(nameKey ? (item.payload?.[nameKey] ?? item.name) : (item.name ?? item.dataKey ?? "value"));
            const itemConfig = own(config, key);
            const color = itemConfig?.color ?? item.color ?? (item.payload?.fill as string | undefined);
            return (
              <div key={index} className="flex w-full items-center gap-2">
                <span aria-hidden className="h-2.5 w-2.5 shrink-0 rounded-[2px] bg-(--swatch)" style={{ "--swatch": color } as React.CSSProperties} />
                <div className="flex flex-1 items-center justify-between gap-3 leading-none">
                  <span className="text-muted-foreground">{itemConfig?.label ?? String(item.name ?? key)}</span>
                  {typeof item.value === "number" ? (
                    <span className="font-mono font-medium text-foreground tabular-nums">{valueFormatter ? valueFormatter(item.value, item) : item.value.toLocaleString("de-DE")}</span>
                  ) : null}
                </div>
              </div>
            );
          })}
      </div>
    </div>
  );
}

export { ChartContainer, ChartTooltip, ChartTooltipContent };
