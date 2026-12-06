import { useEffect, useRef, useState } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import type { PolicyView, PolicyServer, PolicyTool } from "@/lib/types";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { getJson, NetError } from "@/lib/api";
import { serversPost, manageDelete } from "@/lib/manage";
import { useToast } from "@/components/toast";

interface OAuthStatus {
  has_token: boolean;
  expired?: boolean;
  expires_at?: number | null;
  scope?: string | null;
}

/** Renders MCP tools/call result: extracts text content blocks, falls back to raw JSON. */
function McpResult({ result }: { result: unknown }) {
  // MCP result shape: { content: Array<{ type: string; text?: string }>, isError?: boolean }
  if (result !== null && typeof result === "object" && !Array.isArray(result)) {
    const r = result as Record<string, unknown>;
    const content = r["content"];
    if (Array.isArray(content) && content.length > 0) {
      const texts = content
        .filter((c): c is { type: string; text: string } =>
          typeof c === "object" && c !== null && (c as Record<string, unknown>)["type"] === "text"
          && typeof (c as Record<string, unknown>)["text"] === "string")
        .map((c) => c.text);
      if (texts.length > 0) {
        return (
          <div className="flex flex-col gap-1">
            {r["isError"] === true && <p className="text-xs font-medium text-destructive">Tool error</p>}
            {texts.map((t, i) => (
              <pre key={i} className="whitespace-pre-wrap break-all font-mono text-xs">{t}</pre>
            ))}
          </div>
        );
      }
    }
  }
  // fallback: raw JSON
  return <pre className="whitespace-pre-wrap break-all font-mono text-xs">{JSON.stringify(result, null, 2)}</pre>;
}

function OAuthSection({ serverName, manageEnabled }: { serverName: string; manageEnabled: boolean }) {
  const [status, setStatus] = useState<OAuthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);
  const [loginOpen, setLoginOpen] = useState(false);
  const [loginFields, setLoginFields] = useState({
    auth_endpoint: "",
    token_endpoint: "",
    client_id: "",
    scope: "",
  });
  const [polling, setPolling] = useState(false);
  const pollingRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const toast = useToast();

  const stopPolling = () => {
    if (pollingRef.current !== null) {
      clearInterval(pollingRef.current);
      pollingRef.current = null;
    }
  };

  const load = () => {
    setLoading(true);
    void getJson(`/api/v1/servers/${serverName}/oauth`)
      .then((r) => { if (r && typeof r === "object") setStatus(r as OAuthStatus); setLoading(false); })
      .catch(() => { setLoading(false); });
  };

  useEffect(() => {
    load();
    return () => { stopPolling(); };
  }, [serverName]);

  const revoke = async () => {
    setRevoking(true);
    setRevokeError(null);
    try {
      await manageDelete(`/api/v1/servers/${serverName}/oauth`);
      setStatus({ has_token: false });
    } catch (e) {
      setRevokeError(e instanceof NetError ? `Fehler ${e.status}` : e instanceof Error ? e.message : "Fehler");
    } finally {
      setRevoking(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const r = await serversPost(`/api/v1/servers/${serverName}/oauth/start`, loginFields);
      const res = r as { auth_url?: string };
      if (res.auth_url) {
        window.open(res.auth_url, "_blank");
      }
      setPolling(true);
      pollingRef.current = setInterval(() => {
        void getJson(`/api/v1/servers/${serverName}/oauth`).then((result) => {
          if (result && typeof result === "object") {
            const s = result as OAuthStatus;
            if (s.has_token) {
              stopPolling();
              setPolling(false);
              setStatus(s);
              setLoginOpen(false);
              toast.show("Eingeloggt \u2713", "ok");
            }
          }
        }).catch(() => {});
      }, 3000);
    } catch (e) {
      toast.show(e instanceof NetError ? `Fehler ${e.status}` : e instanceof Error ? e.message : "Fehler", "error");
    }
  };

  return (
    <section className="flex flex-col gap-2">
      <h2 className="label-caps text-[15px] font-bold">OAuth / Login</h2>
      <Card>
        <CardContent className="flex flex-col gap-3">
          {loading ? (
            <p className="text-sm text-muted-foreground">Lade …</p>
          ) : status === null || !status.has_token ? (
            <p className="text-sm text-muted-foreground">Kein Token gespeichert.</p>
          ) : (
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-muted-foreground">Status</dt>
              <dd>
                {status.expired ? (
                  <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-orange-100 text-orange-700 dark:bg-orange-900/40 dark:text-orange-300">abgelaufen</span>
                ) : (
                  <span className="rounded-full px-2 py-0.5 text-[11px] font-medium bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300">aktiv</span>
                )}
              </dd>
              {status.expires_at != null && (
                <>
                  <dt className="text-muted-foreground">Läuft ab</dt>
                  <dd className="text-xs">{new Date(status.expires_at * 1000).toLocaleString("de-DE")}</dd>
                </>
              )}
              {status.scope != null && (
                <>
                  <dt className="text-muted-foreground">Scope</dt>
                  <dd className="font-mono text-xs break-all">{status.scope}</dd>
                </>
              )}
            </dl>
          )}
          {revokeError && <p className="text-xs text-destructive">{revokeError}</p>}
          {manageEnabled && status?.has_token && (
            <button
              type="button"
              disabled={revoking}
              onClick={() => { void revoke(); }}
              className="self-start rounded-md border border-destructive/50 px-3 py-1.5 text-xs font-medium text-destructive hover:bg-destructive/10 disabled:opacity-50"
            >
              {revoking ? "Wird gelöscht …" : "Token löschen"}
            </button>
          )}
          {!status?.has_token && manageEnabled && (
            <div className="flex flex-col gap-2">
              {!loginOpen ? (
                <button
                  type="button"
                  onClick={() => setLoginOpen(true)}
                  className="self-start rounded-md bg-foreground px-3 py-1.5 text-xs font-medium text-background"
                >
                  🔑 Einloggen
                </button>
              ) : (
                <form onSubmit={(e) => { void handleLogin(e); }} className="flex flex-col gap-2">
                  <input
                    type="url"
                    placeholder="Auth-Endpoint (https://...)"
                    value={loginFields.auth_endpoint}
                    onChange={(e) => setLoginFields((f) => ({ ...f, auth_endpoint: e.target.value }))}
                    required
                    className="rounded-md border bg-background px-2 py-1.5 text-xs focus:outline-none"
                  />
                  <input
                    type="url"
                    placeholder="Token-Endpoint (https://...)"
                    value={loginFields.token_endpoint}
                    onChange={(e) => setLoginFields((f) => ({ ...f, token_endpoint: e.target.value }))}
                    required
                    className="rounded-md border bg-background px-2 py-1.5 text-xs focus:outline-none"
                  />
                  <input
                    type="text"
                    placeholder="Client-ID"
                    value={loginFields.client_id}
                    onChange={(e) => setLoginFields((f) => ({ ...f, client_id: e.target.value }))}
                    required
                    className="rounded-md border bg-background px-2 py-1.5 text-xs focus:outline-none"
                  />
                  <input
                    type="text"
                    placeholder="Scope (optional)"
                    value={loginFields.scope}
                    onChange={(e) => setLoginFields((f) => ({ ...f, scope: e.target.value }))}
                    className="rounded-md border bg-background px-2 py-1.5 text-xs focus:outline-none"
                  />
                  <div className="flex gap-2">
                    {polling ? (
                      <span className="text-xs text-muted-foreground">Warte auf Token …</span>
                    ) : (
                      <button
                        type="submit"
                        className="self-start rounded-md bg-foreground px-3 py-1.5 text-xs font-medium text-background"
                      >
                        Verbinden →
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => { stopPolling(); setPolling(false); setLoginOpen(false); }}
                      className="self-start rounded-md border px-3 py-1.5 text-xs font-medium text-muted-foreground"
                    >
                      Abbrechen
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}

function ToolTester({ serverName, tools }: { serverName: string; tools: PolicyTool[] }) {
  const [selectedTool, setSelectedTool] = useState(tools[0]?.name ?? "");
  const [args, setArgs] = useState("{}");
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; result?: unknown; error?: string } | null>(null);
  const [argsError, setArgsError] = useState<string | null>(null);

  const run = async () => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(args);
    } catch {
      setArgsError("Ungültiges JSON");
      return;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      setArgsError("Argumente müssen ein JSON-Objekt sein {}");
      return;
    }
    setArgsError(null);
    setRunning(true);
    setResult(null);
    try {
      const r = await serversPost(`/api/v1/servers/${serverName}/tool-call`, {
        tool: selectedTool,
        arguments: parsed,
      });
      setResult(r as { ok: boolean; result?: unknown; error?: string });
    } catch (e) {
      setResult({ ok: false, error: e instanceof Error ? e.message : String(e) });
    } finally {
      setRunning(false);
    }
  };

  return (
    <section className="flex flex-col gap-2">
      <h2 className="label-caps text-[15px] font-bold">Tool testen</h2>
      <Card>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-col gap-1">
            <label className="text-xs text-muted-foreground">Tool</label>
            <select
              value={selectedTool}
              onChange={(e) => setSelectedTool(e.target.value)}
              className="rounded-md border bg-background px-2 py-1.5 text-sm font-mono focus:outline-none"
            >
              {tools.map((t) => (
                <option key={t.name} value={t.name}>{t.name}</option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-1">
            <label className="text-xs text-muted-foreground">Argumente (JSON)</label>
            <textarea
              value={args}
              onChange={(e) => setArgs(e.target.value)}
              rows={4}
              className="rounded-md border bg-background px-2 py-1.5 font-mono text-xs resize-y focus:outline-none"
              spellCheck={false}
            />
            {argsError && <p className="text-xs text-destructive">{argsError}</p>}
          </div>
          <button
            type="button"
            disabled={running}
            onClick={() => { void run(); }}
            className="self-start rounded-md bg-foreground px-3 py-1.5 text-xs font-medium text-background disabled:opacity-50"
          >
            {running ? "Läuft …" : "Ausführen"}
          </button>
          {result !== null && (
            <div className={`rounded-md border p-3 ${result.ok ? "border-green-200 bg-green-50 dark:border-green-800 dark:bg-green-950/20" : "border-red-200 bg-red-50 dark:border-red-800 dark:bg-red-950/20"}`}>
              {result.ok ? (
                <McpResult result={result.result} />
              ) : (
                <p className="font-mono text-xs text-destructive">{result.error}</p>
              )}
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  );
}

export function ServerDetailPage({ d, serverName }: { d: Dashboard; serverName: string }) {
  const [policy, setPolicy] = useState<PolicyView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    void d.transport.policy()
      .then((pv) => { setPolicy(pv); setLoading(false); })
      .catch(() => { setError("Konnte Policy nicht laden."); setLoading(false); });
  }, [d.transport]);

  if (loading) return <CardSkeleton lines={6} />;
  if (error) return <p className="text-sm text-bad">{error}</p>;
  if (!policy || !policy.known) return <p className="text-sm text-muted-foreground">Keine Policy verfügbar.</p>;

  const srv: PolicyServer | undefined = policy.servers.find((s) => s.name === serverName);
  if (!srv) return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-2">
        <a href="#/settings" className="text-sm text-muted-foreground hover:underline">Einstellungen</a>
      </div>
      <p className="text-sm text-muted-foreground">Server &bdquo;{serverName}&ldquo; nicht gefunden.</p>
    </div>
  );

  const isHttp = !srv.start || srv.start.length === 0;
  const toolCount = srv.tools.length + (srv.tools_truncated ?? 0);

  return (
    <div className="flex flex-col gap-4">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2">
        <a href="#/settings" className="text-sm text-muted-foreground hover:underline">Einstellungen</a>
      </div>

      {/* Header */}
      <div className="flex flex-col gap-1">
        <h1 className="text-xl font-bold font-mono">{srv.name}</h1>
        <div className="flex items-center gap-2 flex-wrap">
          <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
            isHttp
              ? "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300"
              : "bg-muted text-muted-foreground"
          }`}>
            {isHttp ? "HTTP" : "Lokal (stdio)"}
          </span>
          <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
            srv.trust === "official"
              ? "bg-green-100 text-green-700 dark:bg-green-900/40 dark:text-green-300"
              : srv.trust === "internal"
              ? "bg-blue-100 text-blue-700 dark:bg-blue-900/40 dark:text-blue-300"
              : srv.trust === "community"
              ? "bg-orange-100 text-orange-700 dark:bg-orange-900/40 dark:text-orange-300"
              : "bg-muted text-muted-foreground"
          }`}>
            {srv.trust}
          </span>
          <span className="text-sm text-muted-foreground">{toolCount} Tools</span>
        </div>
      </div>

      {/* Metadaten-Card */}
      <Card>
        <CardContent>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
            {isHttp ? null : (
              <>
                <dt className="text-muted-foreground">Befehl</dt>
                <dd><code className="text-xs break-all">{srv.start?.join(" ") ?? ""}</code></dd>
              </>
            )}
            <dt className="text-muted-foreground">Trust</dt>
            <dd>{srv.trust}</dd>
          </dl>
        </CardContent>
      </Card>

      {/* Tools */}
      <section className="flex flex-col gap-2">
        <h2 className="label-caps text-[15px] font-bold">Tools ({toolCount})</h2>
        <Card>
          <CardContent>
            {srv.tools.length === 0 ? (
              <p className="text-sm text-muted-foreground">Keine Tools bekannt.</p>
            ) : (
              <Table label="Tools">
                <TableHeader>
                  <TableRow>
                    <TableHead>Tool</TableHead>
                    <TableHead>Effekt</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {srv.tools.map((t) => (
                    <TableRow key={t.name}>
                      <TableCell><code className="text-xs">{t.name}</code></TableCell>
                      <TableCell className="text-muted-foreground text-xs">{t.effect ?? ""}</TableCell>
                    </TableRow>
                  ))}
                  {srv.tools_truncated ? (
                    <TableRow>
                      <TableCell colSpan={2} className="text-xs text-muted-foreground">
                        und {srv.tools_truncated} weitere
                      </TableCell>
                    </TableRow>
                  ) : null}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      </section>

      {/* OAuth section (only for HTTP servers) */}
      {isHttp && <OAuthSection serverName={srv.name} manageEnabled={d.manageEnabled} />}

      {/* Tool Tester (only with --manage and known tools) */}
      {d.manageEnabled && srv.tools.length > 0 && !srv.tools_truncated && (
        <ToolTester serverName={srv.name} tools={srv.tools} />
      )}
    </div>
  );
}
