// SIEM integration status page — shows configuration and forwarded-event counters.
import { useEffect, useState, useCallback } from "react";
import { de } from "@/i18n/de";
import { getJson } from "@/lib/api";
import { Card, CardContent } from "@/components/ui/card";
import { CardSkeleton } from "@/components/states";
import { PageIntro } from "@/components/bits";
import type { Dashboard } from "@/hooks/use-dashboard";

interface SiemTargetStats {
  configured: boolean;
  forwarded: number;
}

interface SiemStats {
  splunk: SiemTargetStats;
  elastic: SiemTargetStats;
  webhook: SiemTargetStats;
}

function StatusChip({ configured }: { configured: boolean }) {
  const t = de.siemPage;
  return configured ? (
    <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300">
      {t.configured}
    </span>
  ) : (
    <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-muted text-muted-foreground">
      {t.notConfigured}
    </span>
  );
}

interface SiemSectionProps {
  title: string;
  stats: SiemTargetStats;
  snippet: string;
  snippetLabel: string;
}

function SiemSection({ title, stats, snippet, snippetLabel }: SiemSectionProps) {
  const t = de.siemPage;
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    void navigator.clipboard.writeText(snippet).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    });
  }

  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-[13px] font-semibold uppercase tracking-wider text-muted-foreground">
        {title}
      </h2>
      <Card>
        <CardContent className="p-4 flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <StatusChip configured={stats.configured} />
            <span className="text-xs text-muted-foreground">
              {t.forwardedCount(stats.forwarded)}
            </span>
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">{snippetLabel}</span>
            <div className="relative">
              <pre className="rounded-md bg-muted px-3 py-2 text-xs font-mono overflow-x-auto whitespace-pre-wrap break-all">
                {snippet}
              </pre>
              <button
                onClick={handleCopy}
                className="absolute right-2 top-2 rounded px-2 py-0.5 text-[11px] bg-background border hover:bg-muted transition-colors"
                aria-label={t.copySnippet}
              >
                {copied ? "✓" : t.copySnippet}
              </button>
            </div>
          </div>
        </CardContent>
      </Card>
    </section>
  );
}

export function SiemPage({ d }: { d: Dashboard }) {
  const [stats, setStats] = useState<SiemStats | null>(null);
  const [error, setError] = useState<string | null>(null);
  void d;

  const load = useCallback(() => {
    void getJson("/api/v1/siem/stats")
      .then((r) => {
        if (r && typeof r === "object") setStats(r as SiemStats);
      })
      .catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    load();
    const id = setInterval(load, 15_000);
    return () => clearInterval(id);
  }, [load]);

  if (error) {
    return (
      <div className="flex flex-col gap-4">
        <p className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">{error}</p>
      </div>
    );
  }

  if (!stats) return <CardSkeleton lines={8} />;

  const t = de.siemPage;

  const splunkSnippet = `# [gateway]\nsplunk_hec_url = "https://splunk.yourcompany.example:8088"\nsplunk_hec_token = "YOUR-HEC-TOKEN"\nsplunk_index = "mcpwarden"`;
  const elasticSnippet = `# [gateway]\nelastic_url = "https://elastic.yourcompany.example:9200"\nelastic_index = "mcpwarden-gate"\nelastic_api_key = "YOUR-API-KEY"`;
  const webhookSnippet = `# [gateway]\nsiem_webhook_url = "https://your-siem.example/ingest"\nsiem_webhook_secret = "your-hmac-secret"`;

  return (
    <div className="flex flex-col gap-6">
      <PageIntro>{t.lead}</PageIntro>

      <SiemSection
        title={t.splunkSection}
        stats={stats.splunk}
        snippet={splunkSnippet}
        snippetLabel={t.copySnippet}
      />
      <SiemSection
        title={t.elasticSection}
        stats={stats.elastic}
        snippet={elasticSnippet}
        snippetLabel={t.copySnippet}
      />
      <SiemSection
        title={t.webhookSection}
        stats={stats.webhook}
        snippet={webhookSnippet}
        snippetLabel={t.copySnippet}
      />
    </div>
  );
}
