import { useEffect, useRef, useState } from "react";
import { Copy, FolderDown, KeyRound, Minimize2, RefreshCw, Settings, Sparkles, X, Zap } from "lucide-react";
import { de } from "@/i18n/de";
import { postJson, getJson, NetError } from "@/lib/api";
import { useToast } from "@/components/toast";
import { cn } from "@/lib/utils";
import type { Dashboard } from "@/hooks/use-dashboard";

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
  return (
    <pre className="rounded-lg bg-muted/60 p-3 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-[280px] overflow-y-auto">
      {toml.split("\n").map((line, i) => {
        const isComment = line.trimStart().startsWith("#");
        const isSectionHeader = /^\s*\[/.test(line);
        return (
          <span
            key={i}
            className={cn(
              "block",
              isComment && "text-muted-foreground",
              isSectionHeader && !isComment && "font-bold text-primary",
            )}
          >
            {line || "\u00a0"}
          </span>
        );
      })}
    </pre>
  );
}

export function PolicyAiFloat({ d }: { d: Dashboard }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [minimised, setMinimised] = useState(false);
  const [status, setStatus] = useState<PolicyAiStatus | null>(null);
  const [description, setDescription] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<PolicyAiResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [savePath, setSavePath] = useState("gateway.toml");
  const [saving, setSaving] = useState(false);
  const [showKeys, setShowKeys] = useState(false);
  const [keyProvider, setKeyProvider] = useState("anthropic");
  const [keyValue, setKeyValue] = useState("");
  const [keySaving, setKeySaving] = useState(false);
  const csrfRef = useRef<string>("");
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  // Load status once when first opened
  useEffect(() => {
    if (open && status === null) {
      getJson("/api/v1/policy-ai/status")
        .then((r) => { if (r && typeof r === "object") setStatus(r as PolicyAiStatus); })
        .catch(() => {});
    }
  }, [open, status]);

  // Trap Escape key
  useEffect(() => {
    if (!open) return;
    const on = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, [open]);

  // Auto-focus textarea when panel opens
  useEffect(() => {
    if (open && !minimised) {
      setTimeout(() => textareaRef.current?.focus(), 120);
    }
  }, [open, minimised]);

  async function getCsrf(): Promise<string> {
    if (csrfRef.current) return csrfRef.current;
    const r = await getJson("/api/v1/policy-ai/csrf") as { csrf?: string };
    csrfRef.current = r?.csrf ?? "";
    return csrfRef.current;
  }

  async function saveToFile() {
    if (!result?.toml || !savePath.trim()) return;
    setSaving(true);
    try {
      const csrf = await getCsrf();
      const r = await postJson("/api/v1/policy-ai/save", { toml: result.toml, path: savePath.trim() }, { "X-MWG-CSRF": csrf }) as { written?: string };
      toast.show(`${P.savedOk} ${r?.written ?? savePath}`, "ok");
    } catch (e) {
      if (e instanceof NetError) {
        const body = (e as NetError & { body?: unknown }).body;
        const msg = body && typeof body === "object" ? (body as { error?: unknown }).error : null;
        toast.show(typeof msg === "string" ? msg : P.savedErr, "error");
      } else {
        toast.show(P.savedErr, "error");
      }
    } finally {
      setSaving(false);
    }
  }

  async function saveKey() {
    if (!keyValue.trim() || keySaving) return;
    setKeySaving(true);
    try {
      const r = await postJson("/api/v1/policy-ai/keys", { provider: keyProvider, key: keyValue.trim() }) as PolicyAiStatus;
      if (r && typeof r === "object") setStatus(r as PolicyAiStatus);
      toast.show(P.keysSavedOk, "ok");
      setKeyValue("");
      setShowKeys(false);
    } catch {
      toast.show(P.keysSavedErr, "error");
    } finally {
      setKeySaving(false);
    }
  }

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
      await postJson("/api/v1/manage/proposals", { toml: result.toml, source: "policy-ai" });
      toast.show(P.appliedOk, "ok");
      setOpen(false);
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

  const unavailable = status !== null && !status.available;

  return (
    <>
      {/* Floating panel */}
      {open && (
        <div
          ref={panelRef}
          role="dialog"
          aria-label={P.title}
          aria-modal="false"
          className={cn(
            "fixed bottom-24 right-6 z-50 w-[400px] max-w-[calc(100vw-3rem)]",
            "rounded-2xl border border-border/60 bg-background shadow-2xl shadow-black/20",
            "flex flex-col overflow-hidden",
            "transition-all duration-300 ease-out",
            minimised ? "h-14" : "max-h-[75vh]",
          )}
          style={{ backdropFilter: "blur(12px)" }}
        >
          {/* Header */}
          <div className="flex items-center gap-2 border-b border-border/40 px-4 py-3 shrink-0">
            <Sparkles className="size-4 text-primary shrink-0" aria-hidden />
            <span className="flex-1 text-sm font-semibold truncate">{P.title}</span>
            <button
              type="button"
              aria-label="API Key Setup"
              onClick={() => setShowKeys((v) => !v)}
              className={cn(
                "rounded-md p-1 transition-colors",
                showKeys
                  ? "bg-primary/15 text-primary"
                  : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
              )}
            >
              <KeyRound className="size-3.5" />
            </button>
            <button
              type="button"
              aria-label="Minimise"
              onClick={() => setMinimised((v) => !v)}
              className="rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors"
            >
              <Minimize2 className="size-3.5" />
            </button>
            <button
              type="button"
              aria-label="Close"
              onClick={() => setOpen(false)}
              className="rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors"
            >
              <X className="size-3.5" />
            </button>
          </div>

          {/* Body — hidden when minimised */}
          {!minimised && (
            <div className="flex flex-col gap-4 overflow-y-auto p-4">
              <p className="text-xs text-muted-foreground leading-relaxed">{P.lead}</p>

              {/* Key setup panel */}
              {showKeys && (
                <div className="rounded-lg border border-border/60 bg-muted/30 p-3 space-y-3">
                  <p className="text-xs font-semibold flex items-center gap-1.5">
                    <Settings className="size-3.5 text-primary" aria-hidden />
                    {P.keysTitle}
                  </p>
                  <p className="text-[11px] text-muted-foreground leading-relaxed">{P.keysLead}</p>
                  <div className="space-y-2">
                    <label className="text-[11px] font-medium text-muted-foreground">{P.keysProvider}</label>
                    <select
                      value={keyProvider}
                      onChange={(e) => setKeyProvider(e.target.value)}
                      className="w-full rounded-lg border bg-background px-2.5 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-primary/50"
                    >
                      <option value="anthropic">Anthropic (Claude)</option>
                      <option value="openrouter">OpenRouter</option>
                      <option value="groq">Groq</option>
                    </select>
                  </div>
                  <div className="space-y-2">
                    <label className="text-[11px] font-medium text-muted-foreground">{P.keysKeyLabel}</label>
                    <div className="flex gap-1.5">
                      <input
                        type="password"
                        value={keyValue}
                        onChange={(e) => setKeyValue(e.target.value)}
                        placeholder={P.keysKeyPlaceholder}
                        className="flex-1 min-w-0 rounded-lg border bg-background px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-primary/50"
                        onKeyDown={(e) => { if (e.key === "Enter") void saveKey(); }}
                      />
                      <button
                        type="button"
                        onClick={() => void saveKey()}
                        disabled={keySaving || !keyValue.trim()}
                        className="flex shrink-0 items-center gap-1.5 rounded-lg bg-primary text-primary-foreground px-3 py-1.5 text-xs font-medium hover:bg-primary/90 disabled:opacity-50 transition-colors"
                      >
                        {keySaving ? <RefreshCw className="size-3 animate-spin" aria-hidden /> : null}
                        {P.keysSaveButton}
                      </button>
                    </div>
                  </div>
                </div>
              )}

              {/* Not-available notice */}
              {unavailable && (
                <div className="rounded-lg border border-warn/40 bg-warn-bg px-3 py-2.5 text-xs text-warn">
                  <p className="font-semibold mb-1">AI Assistant nicht verfügbar</p>
                  <code className="font-mono">
                    {status?.reason === "no_sdk" ? P.notAvailableSdk : P.notAvailableKey}
                  </code>
                </div>
              )}

              {/* Input area */}
              {!unavailable && (
                <>
                  <div className="space-y-1.5">
                    <label htmlFor="pai-float-prompt" className="text-xs font-medium">
                      {P.promptLabel}
                    </label>
                    <textarea
                      id="pai-float-prompt"
                      ref={textareaRef}
                      rows={4}
                      className="w-full rounded-lg border bg-muted/30 px-3 py-2 text-sm font-mono resize-none focus:outline-none focus:ring-2 focus:ring-primary/50 transition-shadow"
                      placeholder={P.promptPlaceholder}
                      value={description}
                      maxLength={MAX_CHARS}
                      onChange={(e) => setDescription(e.target.value)}
                      disabled={loading}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) void generate();
                      }}
                    />
                    <p className="text-[10px] text-muted-foreground text-right">
                      {P.charCount(description.length)} · <kbd className="font-sans opacity-60">⌘↵</kbd> generate
                    </p>
                  </div>

                  {/* Example chips */}
                  <div className="flex flex-wrap gap-1.5">
                    {P.examplePrompts.map((prompt, i) => (
                      <button
                        key={i}
                        type="button"
                        onClick={() => { setDescription(prompt); textareaRef.current?.focus(); }}
                        className="rounded-full border border-border/60 px-2.5 py-1 text-[11px] text-muted-foreground hover:bg-accent hover:text-accent-foreground hover:border-accent transition-colors"
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>

                  {/* Generate button */}
                  <button
                    type="button"
                    onClick={() => void generate()}
                    disabled={loading || !description.trim() || description.length > MAX_CHARS}
                    className={cn(
                      "flex w-full items-center justify-center gap-2 rounded-xl px-4 py-2.5 text-sm font-medium transition-all",
                      "bg-primary text-primary-foreground hover:bg-primary/90 active:scale-[0.98]",
                      "disabled:opacity-50 disabled:cursor-not-allowed disabled:active:scale-100",
                    )}
                  >
                    {loading ? (
                      <RefreshCw className="size-4 animate-spin" aria-hidden />
                    ) : (
                      <Zap className="size-4" aria-hidden />
                    )}
                    {loading ? "Generiere…" : result ? P.regenerateButton : P.generateButton}
                  </button>

                  {/* Error */}
                  {error && (
                    <p className="text-xs text-bad rounded-lg border border-bad/40 bg-bad-bg px-3 py-2">
                      {error}
                    </p>
                  )}

                  {/* Result */}
                  {result && (
                    <div className="space-y-3 border-t border-border/40 pt-4">
                      {result.explanation && (
                        <p className="text-xs text-muted-foreground italic border-l-2 border-primary/40 pl-3 leading-relaxed">
                          <span className="font-semibold not-italic text-foreground">{P.explanationLabel}: </span>
                          {result.explanation}
                        </p>
                      )}
                      <TomlBlock toml={result.toml} />
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={copyToml}
                          className="flex items-center gap-1.5 rounded-lg border border-border/60 px-3 py-1.5 text-xs font-medium hover:bg-accent transition-colors"
                        >
                          <Copy className="size-3" aria-hidden />
                          {P.copyButton}
                        </button>
                        {d.manageEnabled && (
                          <button
                            type="button"
                            onClick={() => void applyPolicy()}
                            disabled={applying}
                            className="flex items-center gap-1.5 rounded-lg border border-primary/40 bg-primary/10 px-3 py-1.5 text-xs font-medium text-primary hover:bg-primary/20 transition-colors disabled:opacity-50"
                          >
                            <RefreshCw className={cn("size-3", applying && "animate-spin")} aria-hidden />
                            {P.applyButton}
                          </button>
                        )}
                      </div>
                      {/* Save to file */}
                      <div className="flex gap-1.5 pt-1 border-t border-border/30">
                        <input
                          type="text"
                          aria-label="Output file path"
                          value={savePath}
                          onChange={(e) => setSavePath(e.target.value)}
                          placeholder="gateway.toml"
                          className="flex-1 min-w-0 rounded-lg border bg-muted/30 px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-primary/50"
                        />
                        <button
                          type="button"
                          onClick={() => void saveToFile()}
                          disabled={saving || !savePath.trim()}
                          className="flex shrink-0 items-center gap-1.5 rounded-lg border border-border/60 px-3 py-1.5 text-xs font-medium hover:bg-accent transition-colors disabled:opacity-50"
                        >
                          <FolderDown className={cn("size-3", saving && "animate-pulse")} aria-hidden />
                          {saving ? "…" : P.saveButton}
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>
      )}

      {/* Floating trigger button */}
      <button
        type="button"
        aria-label={open ? "Close AI Assistant" : "Open AI Assistant"}
        aria-expanded={open}
        onClick={() => { setOpen((v) => !v); setMinimised(false); }}
        className={cn(
          "fixed bottom-6 right-6 z-50",
          "flex items-center justify-center",
          "size-14 rounded-full shadow-lg shadow-black/20",
          "transition-all duration-200 ease-out",
          "hover:scale-110 active:scale-95",
          open
            ? "bg-muted text-muted-foreground border border-border/60"
            : "bg-primary text-primary-foreground",
        )}
      >
        {open ? (
          <X className="size-5" aria-hidden />
        ) : (
          <>
            <Sparkles className="size-5" aria-hidden />
            {/* Pulse ring — only when closed */}
            <span className="absolute inset-0 rounded-full bg-primary/30 animate-ping [animation-duration:2.5s]" aria-hidden />
          </>
        )}
      </button>
    </>
  );
}
