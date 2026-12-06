import { useEffect, useState } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import type { PolicyView, PolicyServer } from "@/lib/types";
import { Card, CardContent } from "@/components/ui/card";
import { CardSkeleton } from "@/components/states";
import { serverHref } from "@/lib/safe-href";
import { getJson, NetError } from "@/lib/api";

interface OAuthStatus {
  has_token: boolean;
  expired?: boolean;
  expires_at?: number | null;
  scope?: string | null;
}

function TrustBadge({ trust }: { trust: string }) {
  const cls = trust === "official"
    ? "bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300"
    : trust === "internal"
    ? "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300"
    : trust === "community"
    ? "bg-orange-100 text-orange-700 dark:bg-orange-900/40 dark:text-orange-300"
    : "bg-muted text-muted-foreground";
  return <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${cls}`}>{trust}</span>;
}

function OAuthBadge({ status }: { status: OAuthStatus | null }) {
  if (status === null) return null;
  if (!status.has_token) return (
    <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-muted text-muted-foreground">kein Login</span>
  );
  if (status.expired) return (
    <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-orange-100 text-orange-700 dark:bg-orange-900/40 dark:text-orange-300">Token expired</span>
  );
  return (
    <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300">eingeloggt</span>
  );
}

function ServerRow({ srv }: { srv: PolicyServer }) {
  const [oauth, setOauth] = useState<OAuthStatus | null>(null);
  const isHttp = !srv.start || srv.start.length === 0;
  const toolCount = srv.tools.length + (srv.tools_truncated ?? 0);
  const href = serverHref(srv.name) ?? "#";

  useEffect(() => {
    if (!isHttp) return; // only HTTP servers need OAuth tokens
    void getJson(`/api/v1/servers/${srv.name}/oauth`)
      .then((r) => {
        if (r && typeof r === "object") setOauth(r as OAuthStatus);
      })
      .catch(() => {}); // no policy or no state_dir: silently ignore
  }, [srv.name, isHttp]);

  return (
    <a href={href} className="flex items-center gap-3 rounded-lg px-4 py-3 hover:bg-muted/50 transition-colors group">
      <div className="min-w-0 flex-1">
        <p className="font-mono text-sm font-medium group-hover:underline">{srv.name}</p>
        <p className="text-xs text-muted-foreground">{toolCount} Tools</p>
      </div>
      <div className="flex items-center gap-2 flex-shrink-0">
        <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
          isHttp ? "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300" : "bg-muted text-muted-foreground"
        }`}>
          {isHttp ? "HTTP" : "stdio"}
        </span>
        <TrustBadge trust={srv.trust} />
        {isHttp && <OAuthBadge status={oauth} />}
      </div>
      <svg aria-hidden className="size-4 text-muted-foreground flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
        <path strokeLinecap="round" strokeLinejoin="round" d="M9 5l7 7-7 7" />
      </svg>
    </a>
  );
}

export function SettingsPage({ d }: { d: Dashboard }) {
  const [policy, setPolicy] = useState<PolicyView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    void d.transport.policy()
      .then((pv) => { setPolicy(pv); setLoading(false); })
      .catch((e) => { setError(e instanceof NetError ? `Fehler ${e.status}` : "Fehler"); setLoading(false); });
  }, [d.transport, d.version]);

  if (loading) return <CardSkeleton lines={4} />;
  if (error) return <p className="text-sm text-bad">{error}</p>;
  if (!policy || !policy.known) return (
    <div className="flex flex-col gap-4">
      <h1 className="text-xl font-bold">Einstellungen</h1>
      <p className="text-sm text-muted-foreground">No policy loaded (start with --policy).</p>
    </div>
  );

  const truncated = policy.servers_truncated ?? 0;

  return (
    <div className="flex flex-col gap-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-bold">Einstellungen</h1>
        <a href="#/health" className="text-sm text-muted-foreground hover:underline">Server-Health →</a>
      </div>

      <section className="flex flex-col gap-2">
        <h2 className="text-[13px] font-semibold uppercase tracking-wider text-muted-foreground">
          MCP-Server ({policy.servers.length + truncated})
        </h2>
        <Card>
          <CardContent className="p-0">
            {policy.servers.length === 0 ? (
              <p className="px-4 py-3 text-sm text-muted-foreground">Keine Server in der Policy.</p>
            ) : (
              <div className="divide-y">
                {policy.servers.map((srv) => <ServerRow key={srv.name} srv={srv} />)}
                {truncated > 0 && (
                  <p className="px-4 py-3 text-xs text-muted-foreground">
                    und {truncated} weitere (zu viele zum Anzeigen)
                  </p>
                )}
              </div>
            )}
          </CardContent>
        </Card>
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-[13px] font-semibold uppercase tracking-wider text-muted-foreground">
          Webhook
        </h2>
        <Card>
          <CardContent className="p-4">
            {policy.webhook_url ? (
              <div className="flex flex-col gap-2">
                <div className="flex items-start gap-2">
                  <span className="text-xs text-muted-foreground w-24 flex-shrink-0 pt-0.5">URL</span>
                  <span className="font-mono text-xs break-all">{policy.webhook_url}</span>
                </div>
                <div className="flex items-start gap-2">
                  <span className="text-xs text-muted-foreground w-24 flex-shrink-0 pt-0.5">Events</span>
                  <span className="font-mono text-xs">{(policy.webhook_events ?? []).join(", ")}</span>
                </div>
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                Not configured — add <code className="font-mono">webhook_url</code> to <code className="font-mono">[gateway]</code> in gateway.toml
              </p>
            )}
          </CardContent>
        </Card>
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-[13px] font-semibold uppercase tracking-wider text-muted-foreground">
          OpenTelemetry
        </h2>
        <Card>
          <CardContent className="p-4">
            {policy.otel_endpoint ? (
              <div className="flex flex-col gap-2">
                <div className="flex items-start gap-2">
                  <span className="text-xs text-muted-foreground w-24 flex-shrink-0 pt-0.5">Endpoint</span>
                  <span className="font-mono text-xs break-all">{policy.otel_endpoint}</span>
                  <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300 flex-shrink-0">Active</span>
                </div>
                {policy.otel_service_name && (
                  <div className="flex items-start gap-2">
                    <span className="text-xs text-muted-foreground w-24 flex-shrink-0 pt-0.5">Service name</span>
                    <span className="font-mono text-xs">{policy.otel_service_name}</span>
                  </div>
                )}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">
                Not configured — add <code className="font-mono">otel_endpoint</code> to <code className="font-mono">[gateway]</code> in gateway.toml
              </p>
            )}
          </CardContent>
        </Card>
      </section>

      {!d.manageEnabled && (
        <p className="text-xs text-muted-foreground">
          Start with <code className="font-mono">--manage --policy gateway.toml</code> to test server tools directly and manage OAuth tokens.
        </p>
      )}
    </div>
  );
}
