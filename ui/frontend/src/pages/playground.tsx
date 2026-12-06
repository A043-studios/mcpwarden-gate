import { useState } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import type { PolicyView } from "@/lib/types";
import { serversPost } from "@/lib/manage";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { InfoNotice } from "@/components/states";

interface ToolDef {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

function getServers(policy: PolicyView): string[] {
  if (!policy.known) return [];
  return policy.servers.map((s) => s.name);
}

export function PlaygroundPage({ d }: { d: Dashboard }) {
  const policyRaw = usePolicy(d, true);
  const policy = policyRaw && !("error" in policyRaw) ? policyRaw : null;
  const servers = policy ? getServers(policy) : [];

  const [server, setServer] = useState("");
  const [tools, setTools] = useState<ToolDef[]>([]);
  const [toolName, setToolName] = useState("");
  const [args, setArgs] = useState("{}");
  const [argsError, setArgsError] = useState("");
  const [loading, setLoading] = useState(false);
  const [probing, setProbing] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; data: unknown } | null>(null);

  const selectedTool = tools.find((t) => t.name === toolName);

  async function loadTools(srv: string) {
    if (!srv) return;
    setProbing(true);
    setTools([]);
    setToolName("");
    setResult(null);
    try {
      const r = await serversPost("/api/v1/servers/probe", { name: srv }) as { ok: boolean; tools?: ToolDef[]; error?: string };
      if (r.ok && r.tools) setTools(r.tools);
      else setResult({ ok: false, data: r.error ?? "Fehler beim Laden der Tools" });
    } catch {
      setResult({ ok: false, data: "Verbindungsfehler" });
    } finally {
      setProbing(false);
    }
  }

  async function callTool() {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(args) as Record<string, unknown>;
    } catch {
      setArgsError("Ungültiges JSON");
      return;
    }
    setArgsError("");
    setLoading(true);
    setResult(null);
    try {
      const r = await serversPost(`/api/v1/servers/${server}/tool-call`, { tool: toolName, arguments: parsed }) as { ok: boolean; result?: unknown; error?: string };
      setResult({ ok: r.ok, data: r.ok ? r.result : (r.error ?? "Fehler") });
    } catch {
      setResult({ ok: false, data: "Verbindungsfehler" });
    } finally {
      setLoading(false);
    }
  }

  if (!policy) {
    return <InfoNotice>Policy wird geladen…</InfoNotice>;
  }

  if (servers.length === 0) {
    return <InfoNotice>Keine Server in der Policy konfiguriert.</InfoNotice>;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Tool Playground</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {/* Server select */}
          <div className="flex flex-wrap items-end gap-3">
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Server
              <select
                value={server}
                onChange={(e) => { setServer(e.target.value); setTools([]); setToolName(""); setResult(null); }}
                className="h-8 rounded-md border bg-background px-2 text-sm text-foreground"
              >
                <option value="">– wählen –</option>
                {servers.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <Button
              variant="outline"
              size="sm"
              disabled={!server || probing}
              onClick={() => void loadTools(server)}
            >
              {probing ? "Lade…" : "Tools laden"}
            </Button>
          </div>

          {/* Tool select */}
          {tools.length > 0 && (
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Tool ({tools.length} gefunden)
              <select
                value={toolName}
                onChange={(e) => { setToolName(e.target.value); setResult(null); }}
                className="h-8 rounded-md border bg-background px-2 text-sm text-foreground"
              >
                <option value="">– wählen –</option>
                {tools.map((t) => <option key={t.name} value={t.name}>{t.name}</option>)}
              </select>
            </label>
          )}

          {/* Tool description */}
          {selectedTool?.description && (
            <p className="text-xs text-muted-foreground italic">{selectedTool.description}</p>
          )}

          {/* Arguments */}
          {toolName && (
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Argumente (JSON)
              <textarea
                value={args}
                onChange={(e) => { setArgs(e.target.value); setArgsError(""); }}
                rows={4}
                className="rounded-md border bg-background px-3 py-2 font-mono text-xs text-foreground resize-y"
                spellCheck={false}
              />
              {argsError && <span className="text-bad text-xs">{argsError}</span>}
            </label>
          )}

          {/* Call button */}
          {toolName && (
            <Button
              disabled={!toolName || loading}
              onClick={() => void callTool()}
              size="sm"
            >
              {loading ? "Rufe auf…" : "Tool aufrufen →"}
            </Button>
          )}
        </CardContent>
      </Card>

      {/* Result */}
      {result !== null && (
        <Card>
          <CardHeader>
            <CardTitle className={`text-sm ${result.ok ? "text-ok" : "text-bad"}`}>
              {result.ok ? "✓ Ergebnis" : "✗ Fehler"}
            </CardTitle>
          </CardHeader>
          <CardContent>
            <pre className="text-xs font-mono whitespace-pre-wrap break-all bg-muted/50 rounded p-3 max-h-80 overflow-y-auto">
              {typeof result.data === "string" ? result.data : JSON.stringify(result.data, null, 2)}
            </pre>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
