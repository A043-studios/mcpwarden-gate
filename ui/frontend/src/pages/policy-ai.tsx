import { useEffect, useRef, useState } from "react";
import { Copy, RefreshCw, Sparkles, Zap } from "lucide-react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { postJson, getJson, NetError } from "@/lib/api";
import { serversPost } from "@/lib/manage";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/toast";
import { cn } from "@/lib/utils";

const P = de.policyAiPage;
const MAX_CHARS = 2000;

interface PolicyAiStatus {
  available: boolean;
  reason: "ok" | "no_sdk" | "no_key";
}

interface PolicyAiResult {
  toml: string;
  explanation: string;
}

function TomlBlock({ toml }: { toml: string }) {
  const lines = toml.split("\n");
  return (
    <pre className="rounded-lg bg-muted/50 p-4 font-mono text-xs leading-relaxed overflow-x-auto max-h-[500px] overflow-y-auto">
      {lines.map((line, i) => {
        const isComment = line.trimStart().startsWith("#");
        const isSectionHeader = /^\s*\[/.test(line);
        return (
          <span key={i} className={cn(
            "block",
            isComment && "text-muted-foreground",
            isSectionHeader && !isComment && "font-bold text-primary",
          )}>
            {line || "\u00a0"}
          </span>
        );
      })}
    </pre>
  );
}

export function PolicyAiPage({ d }: { d: Dashboard }) {
  const toast = useToast();
  const [status, setStatus] = useState<PolicyAiStatus | null>(null);
  const [description, setDescription] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<PolicyAiResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    getJson("/api/v1/policy-ai/status").then((r) => {
      if (r && typeof r === "object") setStatus(r as PolicyAiStatus);
    }).catch(() => {});
  }, []);

  async function generate() {
    if (!description.trim() || loading) return;
    setLoading(true);
    setResult(null);
    setError(null);
    try {
      const r = await postJson("/api/v1/policy-ai/generate", { description }) as PolicyAiResult;
      setResult(r);
    } catch (e) {
      if (e instanceof NetError) {
        const body = (e as NetError & { body?: unknown }).body;
        const msg = body && typeof body === "object" ? (body as { error?: unknown }).error : null;
        setError(typeof msg === "string" ? msg : `HTTP ${e.status}`);
      } else {
        setError("Verbindungsfehler");
      }
    } finally {
      setLoading(false);
    }
  }

  async function applyPolicy() {
    if (!result?.toml) return;
    setApplying(true);
    try {
      await serversPost("/api/v1/manage/proposals", { toml: result.toml, source: "policy-ai" });
      toast.show(P.appliedOk, "ok");
    } catch {
      toast.show(P.appliedErr, "error");
    } finally {
      setApplying(false);
    }
  }

  function copyToml() {
    if (!result?.toml) return;
    void navigator.clipboard.writeText(result.toml).then(() => toast.show(P.copyButton, "ok"));
  }

  function fillExample(example: string) {
    setDescription(example);
    textareaRef.current?.focus();
  }

  if (status && !status.available) {
    return (
      <div className="space-y-4">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <Sparkles aria-hidden className="size-4" />
              {P.title}
            </CardTitle>
            <p className="text-sm text-muted-foreground">{P.lead}</p>
          </CardHeader>
          <CardContent>
            <div className="rounded-lg border border-warn/40 bg-warn-bg px-4 py-3 text-sm text-warn">
              <p className="font-semibold mb-1">AI Assistant nicht verfügbar</p>
              <code className="text-xs">
                {status.reason === "no_sdk" ? P.notAvailableSdk : P.notAvailableKey}
              </code>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <Sparkles aria-hidden className="size-4" />
            {P.title}
          </CardTitle>
          <p className="text-sm text-muted-foreground">{P.lead}</p>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <label htmlFor="policy-ai-prompt" className="text-sm font-medium">
              {P.promptLabel}
            </label>
            <textarea
              id="policy-ai-prompt"
              ref={textareaRef}
              rows={4}
              className="w-full rounded-lg border bg-background px-3 py-2 text-sm font-mono resize-y focus:outline-none focus:ring-2 focus:ring-primary/50"
              placeholder={P.promptPlaceholder}
              value={description}
              maxLength={MAX_CHARS}
              onChange={(e) => setDescription(e.target.value)}
              disabled={loading}
            />
            <p className="text-xs text-muted-foreground text-right">
              {P.charCount(description.length)}
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            {P.examplePrompts.map((prompt, i) => (
              <button
                key={i}
                type="button"
                onClick={() => fillExample(prompt)}
                className="rounded-full border px-3 py-1 text-xs text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors"
              >
                {prompt}
              </button>
            ))}
          </div>

          <Button
            onClick={() => void generate()}
            disabled={loading || !description.trim() || description.length > MAX_CHARS}
            className="gap-2"
          >
            <Zap aria-hidden className="size-4" />
            {loading ? "Generiere…" : result ? P.regenerateButton : P.generateButton}
          </Button>

          {error ? (
            <p className="text-sm text-bad rounded-lg border border-bad/40 bg-bad-bg px-3 py-2">{error}</p>
          ) : null}
        </CardContent>
      </Card>

      {result ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">Generierte gateway.toml</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {result.explanation ? (
              <p className="text-sm text-muted-foreground italic border-l-2 border-primary/30 pl-3">
                <span className="font-semibold not-italic text-foreground">{P.explanationLabel}: </span>
                {result.explanation}
              </p>
            ) : null}

            <TomlBlock toml={result.toml} />

            <div className="flex gap-2 flex-wrap">
              <Button variant="outline" size="sm" onClick={copyToml} className="gap-2">
                <Copy aria-hidden className="size-3" />
                {P.copyButton}
              </Button>
              {d.manageEnabled ? (
                <Button variant="outline" size="sm" onClick={() => void applyPolicy()} disabled={applying} className="gap-2">
                  <RefreshCw aria-hidden className={cn("size-3", applying && "animate-spin")} />
                  {P.applyButton}
                </Button>
              ) : null}
            </div>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
