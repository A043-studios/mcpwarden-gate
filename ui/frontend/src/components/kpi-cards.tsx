import { useId, useState } from "react";
import { motion, type Variants } from "motion/react";
import { AlertTriangle, ArrowDown, ArrowUp, CheckCircle2, HelpCircle, Info, Minus, ShieldX } from "lucide-react";
import { de } from "@/i18n/de";
import { chainState, type ChainState } from "@/lib/chain";
import { compare, formatDelta, formatInt, formatQuota, type Delta } from "@/lib/format";
import type { Model, Stats, Totals } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";

function DeltaBadge({ delta }: { delta: Delta }) {
  if (delta.kind === "none") return null;
  const Icon = delta.kind === "up" ? ArrowUp : delta.kind === "down" ? ArrowDown : Minus;
  const word = delta.kind === "up" ? de.kpi.up : delta.kind === "down" ? de.kpi.down : de.kpi.flat;
  return (
    <Badge variant="muted" title={de.kpi.vsPrevious}>
      <Icon aria-hidden />
      <span aria-hidden>{formatDelta(delta)}</span>
      <span className="sr-only">{`${word}: ${formatDelta(delta)} ${de.kpi.vsPrevious}`}</span>
    </Badge>
  );
}

function Kpi({ title, value, sub, source, delta, extra }: { title: string; value: string; sub?: string; source: string; delta?: Delta; extra?: React.ReactNode }) {
  // the source of the number: behind a small info button (tooltip and a detail that opens), text only
  const [open, setOpen] = useState(false);
  const id = useId();
  return (
    <Card className="gap-2 py-4 h-full">
      <CardContent className="flex flex-col gap-1">
        <div className="flex items-center justify-between gap-2">
          <h2 className="label-caps flex items-center gap-1 text-[14px] font-medium text-muted-foreground">
            {title}
            <button
              type="button"
              aria-expanded={open}
              aria-controls={id}
              aria-label={`${title}: ${open ? de.info.hide : de.info.show}`}
              title={source}
              onClick={() => setOpen((v) => !v)}
              className="inline-flex size-5 items-center justify-center rounded-sm text-muted-foreground hover:bg-accent hover:text-accent-foreground focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-ring"
            >
              <Info aria-hidden className="size-3.5" />
            </button>
          </h2>
          {delta ? <DeltaBadge delta={delta} /> : null}
        </div>
        <p className="text-2xl font-bold leading-tight tracking-tight tabular-nums [overflow-wrap:anywhere] 2xl:text-3xl">{value}</p>
        {sub ? <p className="text-xs text-muted-foreground tabular-nums">{sub}</p> : null}
        {extra}
        <p id={id} hidden={!open} className="mt-1 text-[11px] leading-snug text-muted-foreground">{source}</p>
      </CardContent>
    </Card>
  );
}

const kpiVariant: Variants = {
  hidden: { opacity: 0, y: 12 },
  visible: (i: number) => ({
    opacity: 1,
    y: 0,
    transition: { duration: 0.3, delay: i * 0.05, ease: "easeOut" },
  }),
};

const CHAIN_ICON: Record<ChainState, typeof CheckCircle2> = { ok: CheckCircle2, warn: AlertTriangle, broken: ShieldX, unknown: HelpCircle };
const CHAIN_VARIANT: Record<ChainState, "ok" | "warn" | "bad"> = { ok: "ok", warn: "warn", broken: "bad", unknown: "bad" };

export function KpiCards({ stats, model }: { stats: Stats | null; model: Model | null }) {
  const t: Totals | null = stats ? stats.totals : null;
  const prev = stats?.previous ?? null;
  // a comparison only when both periods have data; a previous value of 0 gives "–" (see compare())
  const both = !!t && !!prev && t.calls > 0 && prev.calls > 0;
  const cmp = (k: keyof Totals): Delta => (t ? compare(t[k], prev ? prev[k] : null, both) : { kind: "none" });
  const state = chainState(model);
  const ChainIcon = CHAIN_ICON[state];

  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
      <motion.div custom={0} variants={kpiVariant} initial="hidden" animate="visible">
        <Kpi title={de.kpi.sessions.title} value={t ? formatInt(t.sessions) : "–"} source={de.kpi.sessions.source} delta={cmp("sessions")} />
      </motion.div>
      <motion.div custom={1} variants={kpiVariant} initial="hidden" animate="visible">
        <Kpi title={de.kpi.calls.title} value={t ? formatInt(t.calls) : "–"} sub={t ? de.kpi.calls.allowed(formatInt(t.allowed)) : undefined} source={de.kpi.calls.source} delta={cmp("calls")} />
      </motion.div>
      <motion.div custom={2} variants={kpiVariant} initial="hidden" animate="visible">
        <Kpi title={de.kpi.blocked.title} value={t ? formatInt(t.blocked) : "–"} sub={t ? de.kpi.blocked.quota(formatQuota(t.blocked, t.calls)) : undefined} source={de.kpi.blocked.source} delta={cmp("blocked")} />
      </motion.div>
      <motion.div custom={3} variants={kpiVariant} initial="hidden" animate="visible">
        <Kpi title={de.kpi.asked.title} value={t ? formatInt(t.asked) : "–"} sub={t ? de.kpi.asked.split(formatInt(t.granted), formatInt(t.denied), formatInt(t.stamped)) : undefined} source={de.kpi.asked.source} delta={cmp("asked")} />
      </motion.div>
      <motion.div custom={4} variants={kpiVariant} initial="hidden" animate="visible">
        <Kpi title={de.kpi.foreign.title} value={t ? formatInt(t.foreign_destinations) : "–"} sub={de.kpi.foreign.hint} source={de.kpi.foreign.source} delta={cmp("foreign_destinations")} />
      </motion.div>
      <motion.div custom={5} variants={kpiVariant} initial="hidden" animate="visible">
        <Kpi
          title={de.kpi.chain.title}
          value={de.kpi.chain.value[state]}
          source={de.kpi.chain.source}
          extra={<Badge variant={CHAIN_VARIANT[state]} className="mt-1"><ChainIcon aria-hidden />{de.chain.heading[state].replace("Chain status: ", "")}</Badge>}
        />
      </motion.div>
    </div>
  );
}
