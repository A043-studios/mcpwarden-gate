import { useState } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import type { PolicyView } from "@/lib/types";
import { serversPost } from "@/lib/manage";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { InfoNotice } from "@/components/states";

interface DryRunResult {
  ok: boolean;
  decision?: string;
  control?: string;
  reason?: string;
  notes?: string[];
  error?: string;
}

function getProfiles(policy: PolicyView): string[] {
  if (!policy.known) return [];
  return ["default", ...policy.profiles.map((p) => p.name)];
}

function VerdictBadge({ verdict }: { verdict: string }) {
  const cls =
    verdict === "allow" ? "bg-ok/10 text-ok border border-ok/30"
    : verdict === "deny" ? "bg-bad/10 text-bad border border-bad/30"
    : "bg-warn/10 text-warn border border-warn/30";
  return (
    <span className={`inline-flex items-center rounded-full px-3 py-1 text-sm font-semibold ${cls}`}>
      {verdict === "allow" ? "✓ allowed" : verdict === "deny" ? "✗ denied" : "⏳ approval required"}
    </span>
  );
}

export function PolicyDryRunPage({ d }: { d: Dashboard }) {
  const policyRaw = usePolicy(d, true);
  const policy = policyRaw && !("error" in policyRaw) ? policyRaw : null;
  const profiles = policy ? getProfiles(policy) : ["default"];

  const [tool, setTool] = useState("");
  const [profile, setProfile] = useState("default");
  const [args, setArgs] = useState("{}");
  const [argsError, setArgsError] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<DryRunResult | null>(null);

  async function check() {
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(args) as Record<string, unknown>;
    } catch {
      setArgsError("Invalid JSON");
      return;
    }
    setArgsError("");
    setLoading(true);
    setResult(null);
    try {
      const r = await serversPost("/api/v1/policy/dry-run", { tool, profile, arguments: parsed }) as DryRunResult;
      setResult(r);
    } catch {
      setResult({ ok: false, error: "Connection error" });
    } finally {
      setLoading(false);
    }
  }

  if (!policy) {
    return <InfoNotice>Loading policy…</InfoNotice>;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Policy Dry-Run</CardTitle>
          <p className="text-xs text-muted-foreground">Simulates the policy decision for a tool call without executing it.</p>
        </CardHeader>
        <CardContent className="space-y-4">
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Tool (server.toolname)
            <input
              type="text"
              value={tool}
              onChange={(e) => setTool(e.target.value)}
              placeholder="e.g. filesystem.read_file"
              className="h-8 rounded-md border bg-background px-3 font-mono text-sm text-foreground"
            />
          </label>

          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Profile
            <select
              value={profile}
              onChange={(e) => setProfile(e.target.value)}
              className="h-8 rounded-md border bg-background px-2 text-sm text-foreground"
            >
              {profiles.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </label>

          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            Arguments (JSON, for egress check)
            <textarea
              value={args}
              onChange={(e) => { setArgs(e.target.value); setArgsError(""); }}
              rows={3}
              className="rounded-md border bg-background px-3 py-2 font-mono text-xs text-foreground resize-y"
              spellCheck={false}
            />
            {argsError && <span className="text-bad text-xs">{argsError}</span>}
          </label>

          <Button
            disabled={!tool.includes(".") || loading}
            onClick={() => void check()}
            size="sm"
          >
            {loading ? "Checking…" : "Check policy →"}
          </Button>
        </CardContent>
      </Card>

      {result !== null && (
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Decision</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {result.ok && result.decision ? (
              <>
                <VerdictBadge verdict={result.decision} />
                {result.control && (
                  <p className="text-xs text-muted-foreground">
                    <span className="font-medium">Control:</span> <code className="font-mono">{result.control}</code>
                  </p>
                )}
                {result.reason && (
                  <p className="text-xs text-muted-foreground">
                    <span className="font-medium">Reason:</span> {result.reason}
                  </p>
                )}
                {result.notes && result.notes.length > 0 && (
                  <ul className="mt-2 space-y-1">
                    {result.notes.map((n, i) => (
                      <li key={i} className="text-xs text-muted-foreground before:content-['·_'] before:mr-1">{n}</li>
                    ))}
                  </ul>
                )}
              </>
            ) : (
              <p className="text-xs text-bad">{result.error ?? "Unknown error"}</p>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
