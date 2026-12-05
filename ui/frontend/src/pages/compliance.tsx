// Compliance page: SOC2 and DORA report viewer. Calls /api/v1/compliance?format=soc2|dora.
import { useState } from "react";
import { Download, RefreshCw, Shield } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { getJson } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { PageIntro } from "@/components/bits";

const C = de.compliancePage;

// ── Types ─────────────────────────────────────────────────────────────────────

interface Soc2Evidence {
  ts: string;
  event: string;
  session?: string;
  tool?: string;
}

interface Soc2Control {
  id: string;
  title: string;
  summary: string;
  count: number;
  evidence: Soc2Evidence[];
}

interface Soc2Report {
  format: "soc2";
  generated_at: string;
  since: string;
  controls: Soc2Control[];
}

interface DoraArticle {
  id: string;
  title: string;
  incident_count: number;
  block_counts: Record<string, number>;
  evidence: Soc2Evidence[];
}

interface DoraReport {
  format: "dora";
  generated_at: string;
  since: string;
  articles: DoraArticle[];
}

type ComplianceReport = Soc2Report | DoraReport;

// ── Helpers ───────────────────────────────────────────────────────────────────

function defaultSince(): string {
  const d = new Date();
  d.setDate(d.getDate() - 30);
  return d.toISOString().slice(0, 10);
}

function isAllZero(report: ComplianceReport): boolean {
  if (report.format === "soc2") {
    return report.controls.every((c) => c.count === 0);
  }
  return report.articles.every((a) => a.incident_count === 0 && Object.values(a.block_counts).every((v) => v === 0));
}

function downloadJson(report: ComplianceReport, format: string) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.setAttribute("href", url);
  a.setAttribute("download", `compliance-${format}-${new Date().toISOString().slice(0, 10)}.json`);
  a.click();
  URL.revokeObjectURL(url);
}

// ── SOC2 card ─────────────────────────────────────────────────────────────────

function Soc2Card({ control }: { control: Soc2Control }) {
  const [open, setOpen] = useState(false);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="normal-case tracking-normal flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <code className="rounded bg-muted px-1.5 py-0.5 text-sm font-mono">{control.id}</code>
            <span className="font-semibold text-base">{control.title}</span>
          </span>
          <span className="rounded-full bg-primary/10 text-primary text-xs font-semibold px-2.5 py-0.5 tabular-nums">
            {control.count}
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <p className="text-sm text-muted-foreground">{control.summary}</p>
        {control.evidence.length > 0 && (
          <div>
            <button
              type="button"
              onClick={() => setOpen((v) => !v)}
              className="text-xs font-medium text-primary underline underline-offset-2 hover:no-underline"
            >
              {open ? "Hide evidence" : `Show ${control.evidence.length} evidence item(s)`}
            </button>
            {open && (
              <ul className="mt-2 flex flex-col gap-1 rounded-md border bg-muted/30 p-2">
                {control.evidence.map((ev, i) => (
                  <li key={i} className="text-xs text-muted-foreground">
                    <span className="font-mono text-foreground">{ev.ts}</span>{" "}
                    {ev.event}
                    {ev.tool ? <> · <code>{ev.tool}</code></> : null}
                    {ev.session ? <> · session <code>{ev.session}</code></> : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ── DORA article card ──────────────────────────────────────────────────────────

function DoraCard({ article }: { article: DoraArticle }) {
  const [open, setOpen] = useState(false);
  const blockEntries = Object.entries(article.block_counts);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="normal-case tracking-normal flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <code className="rounded bg-muted px-1.5 py-0.5 text-sm font-mono">{article.id}</code>
            <span className="font-semibold text-base">{article.title}</span>
          </span>
          <span className="rounded-full bg-primary/10 text-primary text-xs font-semibold px-2.5 py-0.5 tabular-nums">
            {article.incident_count} incidents
          </span>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {blockEntries.length > 0 && (
          <dl className="flex flex-wrap gap-x-4 gap-y-1 text-sm">
            {blockEntries.map(([k, v]) => (
              <div key={k} className="flex items-center gap-1">
                <dt className="text-muted-foreground"><code>{k}</code>:</dt>
                <dd className="font-semibold tabular-nums">{v}</dd>
              </div>
            ))}
          </dl>
        )}
        {article.evidence.length > 0 && (
          <div>
            <button
              type="button"
              onClick={() => setOpen((v) => !v)}
              className="text-xs font-medium text-primary underline underline-offset-2 hover:no-underline"
            >
              {open ? "Hide evidence" : `Show ${article.evidence.length} evidence item(s)`}
            </button>
            {open && (
              <ul className="mt-2 flex flex-col gap-1 rounded-md border bg-muted/30 p-2">
                {article.evidence.map((ev, i) => (
                  <li key={i} className="text-xs text-muted-foreground">
                    <span className="font-mono text-foreground">{ev.ts}</span>{" "}
                    {ev.event}
                    {ev.tool ? <> · <code>{ev.tool}</code></> : null}
                    {ev.session ? <> · session <code>{ev.session}</code></> : null}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export function CompliancePage({ d: _d }: { d: Dashboard }) {
  const [tab, setTab] = useState<"soc2" | "dora">("soc2");
  const [since, setSince] = useState(defaultSince);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function generate() {
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const data = await getJson(`/api/v1/compliance?format=${tab}&since=${since}`);
      setReport(data as ComplianceReport);
    } catch (e) {
      setError(e instanceof Error ? e.message : C.errorLoading);
    } finally {
      setLoading(false);
    }
  }

  const empty = report !== null && isAllZero(report);

  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{C.subtitle}</PageIntro>

      {/* Controls bar */}
      <div className="flex flex-wrap items-center gap-3">
        {/* Tab switcher */}
        <div className="inline-flex rounded-md border bg-muted p-0.5" role="tablist" aria-label="Compliance format">
          {(["soc2", "dora"] as const).map((t) => (
            <button
              key={t}
              role="tab"
              aria-selected={tab === t}
              onClick={() => { setTab(t); setReport(null); setError(null); }}
              className={`rounded px-3 py-1 text-sm font-medium transition-colors ${tab === t ? "bg-background shadow text-foreground" : "text-muted-foreground hover:text-foreground"}`}
            >
              {t === "soc2" ? C.tabSoc2 : C.tabDora}
            </button>
          ))}
        </div>

        {/* Since date */}
        <label className="flex items-center gap-2 text-sm">
          <span className="text-muted-foreground">{C.since}</span>
          <input
            type="date"
            value={since}
            onChange={(e) => setSince(e.target.value)}
            className="rounded border bg-background px-2 py-1 text-sm"
          />
        </label>

        {/* Generate button */}
        <Button onClick={() => void generate()} disabled={loading}>
          {loading ? <RefreshCw className="mr-1.5 h-3.5 w-3.5 animate-spin" /> : <Shield className="mr-1.5 h-3.5 w-3.5" />}
          {loading ? "Generating…" : C.generate}
        </Button>

        {/* Download button (only when a report exists) */}
        {report && (
          <Button variant="outline" onClick={() => downloadJson(report, tab)}>
            <Download className="mr-1.5 h-3.5 w-3.5" />
            {C.download}
          </Button>
        )}
      </div>

      {/* Error */}
      {error && (
        <div role="alert" className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">
          {C.errorLoading}: {error}
        </div>
      )}

      {/* Empty state */}
      {report && empty && (
        <p className="grid min-h-24 place-items-center rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">
          {C.noData}
        </p>
      )}

      {/* SOC2 report */}
      {report && report.format === "soc2" && !empty && (
        <div className="flex flex-col gap-3">
          {report.controls.map((ctrl) => (
            <Soc2Card key={ctrl.id} control={ctrl} />
          ))}
        </div>
      )}

      {/* DORA report */}
      {report && report.format === "dora" && !empty && (
        <div className="flex flex-col gap-3">
          {report.articles.map((art) => (
            <DoraCard key={art.id} article={art} />
          ))}
        </div>
      )}
    </div>
  );
}
