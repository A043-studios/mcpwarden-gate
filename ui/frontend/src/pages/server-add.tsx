import { useState } from "react";
import { de } from "@/i18n/de";
import { serversPost } from "@/lib/manage";
import { Card, CardContent } from "@/components/ui/card";
import { useToast } from "@/components/toast";

const T = de.serverAdd;

type Transport = "stdio" | "http";
type Trust = "official" | "community" | "third_party";

interface CatalogEntry {
  name: string;
  transport: Transport;
  command: string[];
  trust: Trust;
}

const CATALOG: CatalogEntry[] = [
  { name: "filesystem", transport: "stdio",
    command: ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
    trust: "official" },
  { name: "brave-search", transport: "stdio",
    command: ["npx", "-y", "@modelcontextprotocol/server-brave-search"],
    trust: "official" },
  { name: "fetch", transport: "stdio",
    command: ["uvx", "mcp-server-fetch"],
    trust: "official" },
  { name: "github", transport: "stdio",
    command: ["npx", "-y", "@modelcontextprotocol/server-github"],
    trust: "official" },
  { name: "sqlite", transport: "stdio",
    command: ["uvx", "mcp-server-sqlite", "--db-path", "/tmp/db.sqlite"],
    trust: "official" },
  { name: "playwright", transport: "stdio",
    command: ["npx", "-y", "@playwright/mcp"],
    trust: "community" },
];

interface ProbeResult {
  ok: boolean;
  tools?: Array<{ name: string; description?: string }>;
  toml_snippet?: string;
  error?: string;
}

interface Props {
  onClose: () => void;
}

export function ServerAddWizard({ onClose }: Props) {
  const toast = useToast();
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [transport, setTransport] = useState<Transport>("stdio");
  const [name, setName] = useState("");
  const [commandStr, setCommandStr] = useState("");
  const [url, setUrl] = useState("");
  const [trust, setTrust] = useState<Trust>("third_party");
  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<ProbeResult | null>(null);

  function applyPreset(entry: CatalogEntry) {
    setTransport(entry.transport);
    setName(entry.name);
    setCommandStr(entry.command.join(" "));
    setTrust(entry.trust);
    setStep(2);
  }

  async function runProbe() {
    setProbing(true);
    setProbeResult(null);
    setStep(3);
    try {
      const body: Record<string, unknown> = { name, transport, trust };
      if (transport === "stdio") {
        body.command = commandStr.trim().split(/\s+/).filter(Boolean);
      } else {
        body.url = url;
      }
      const result = await serversPost("/api/v1/servers/probe-config", body);
      setProbeResult(result as ProbeResult);
    } catch (e) {
      setProbeResult({ ok: false, error: e instanceof Error ? e.message : String(e) });
    } finally {
      setProbing(false);
    }
  }

  async function copySnippet(snippet: string) {
    try {
      await navigator.clipboard.writeText(snippet);
      toast.show(T.copySnippet, "ok");
    } catch {
      toast.show(T.copySnippet, "error");
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-end"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="relative flex h-full w-full max-w-lg flex-col bg-background shadow-xl border-l">
        {/* Header */}
        <div className="flex items-center justify-between border-b px-5 py-4">
          <div>
            <h2 className="text-base font-semibold">{T.title}</h2>
            <p className="text-xs text-muted-foreground">
              {step === 1 ? T.step1 : step === 2 ? T.step2 : T.step3}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-md px-2 py-1 text-sm text-muted-foreground hover:bg-muted"
          >
            {T.close}
          </button>
        </div>

        {/* Step indicators */}
        <div className="flex gap-1 px-5 py-3">
          {[1, 2, 3].map((s) => (
            <span
              key={s}
              className={`h-1 flex-1 rounded-full ${step >= s ? "bg-foreground" : "bg-muted"}`}
            />
          ))}
        </div>

        {/* Content */}
        <div className="flex-1 overflow-y-auto px-5 py-4">
          {/* Step 1: Type */}
          {step === 1 && (
            <div className="flex flex-col gap-5">
              <div className="flex gap-3">
                <button
                  type="button"
                  onClick={() => { setTransport("stdio"); setStep(2); }}
                  className="flex-1 rounded-xl border-2 border-foreground/20 px-4 py-5 text-left hover:border-foreground/60 focus:outline-none"
                >
                  <p className="font-semibold">{T.typeStdio}</p>
                  <p className="mt-1 text-xs text-muted-foreground">npx, uvx, python …</p>
                </button>
                <button
                  type="button"
                  onClick={() => { setTransport("http"); setStep(2); }}
                  className="flex-1 rounded-xl border-2 border-foreground/20 px-4 py-5 text-left hover:border-foreground/60 focus:outline-none"
                >
                  <p className="font-semibold">{T.typeHttp}</p>
                  <p className="mt-1 text-xs text-muted-foreground">https://…</p>
                </button>
              </div>

              <div>
                <p className="mb-2 text-xs font-medium text-muted-foreground uppercase tracking-wide">{T.catalog}</p>
                <div className="flex flex-wrap gap-2">
                  {CATALOG.map((entry) => (
                    <button
                      key={entry.name}
                      type="button"
                      onClick={() => applyPreset(entry)}
                      className="rounded-full border px-3 py-1 text-xs font-mono hover:bg-muted"
                    >
                      {entry.name}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* Step 2: Configuration */}
          {step === 2 && (
            <div className="flex flex-col gap-4">
              <div className="flex flex-col gap-1">
                <label className="text-xs text-muted-foreground">{T.fieldName}</label>
                <input
                  type="text"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="mein-server"
                  className="rounded-md border bg-background px-3 py-2 text-sm font-mono focus:outline-none"
                />
              </div>

              {transport === "stdio" ? (
                <div className="flex flex-col gap-1">
                  <label className="text-xs text-muted-foreground">{T.fieldCommand}</label>
                  <input
                    type="text"
                    value={commandStr}
                    onChange={(e) => setCommandStr(e.target.value)}
                    placeholder="npx -y @modelcontextprotocol/server-filesystem /tmp"
                    className="rounded-md border bg-background px-3 py-2 text-sm font-mono focus:outline-none"
                  />
                </div>
              ) : (
                <div className="flex flex-col gap-1">
                  <label className="text-xs text-muted-foreground">{T.fieldUrl}</label>
                  <input
                    type="url"
                    value={url}
                    onChange={(e) => setUrl(e.target.value)}
                    placeholder="https://example.com/mcp"
                    className="rounded-md border bg-background px-3 py-2 text-sm font-mono focus:outline-none"
                  />
                </div>
              )}

              <div className="flex flex-col gap-1">
                <label className="text-xs text-muted-foreground">{T.fieldTrust}</label>
                <select
                  value={trust}
                  onChange={(e) => setTrust(e.target.value as Trust)}
                  className="rounded-md border bg-background px-3 py-2 text-sm focus:outline-none"
                >
                  <option value="official">official</option>
                  <option value="community">community</option>
                  <option value="third_party">third_party</option>
                </select>
              </div>

              <div className="flex gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="rounded-md border px-3 py-2 text-sm text-muted-foreground hover:bg-muted"
                >
                  ← Zurück
                </button>
                <button
                  type="button"
                  disabled={!name.trim() || (transport === "stdio" ? !commandStr.trim() : !url.trim())}
                  onClick={() => { void runProbe(); }}
                  className="flex-1 rounded-md bg-foreground px-3 py-2 text-sm font-medium text-background disabled:opacity-50"
                >
                  {T.probe} →
                </button>
              </div>
            </div>
          )}

          {/* Step 3: Probe result */}
          {step === 3 && (
            <div className="flex flex-col gap-4">
              {probing && (
                <div className="flex items-center gap-2 text-sm text-muted-foreground">
                  <span className="inline-block size-4 animate-spin rounded-full border-2 border-current border-t-transparent" />
                  {T.probing}
                </div>
              )}

              {!probing && probeResult && (
                probeResult.ok ? (
                  <div className="flex flex-col gap-4">
                    <section className="flex flex-col gap-2">
                      <h3 className="text-sm font-semibold">{T.toolsFound}</h3>
                      <Card>
                        <CardContent>
                          {probeResult.tools && probeResult.tools.length > 0 ? (
                            <ol className="flex flex-col gap-1">
                              {probeResult.tools.map((tool, i) => (
                                <li key={tool.name} className="text-sm">
                                  <span className="text-muted-foreground mr-2">{i + 1}.</span>
                                  <code className="font-mono text-xs">{tool.name}</code>
                                  {tool.description && (
                                    <span className="text-muted-foreground ml-2 text-xs">
                                      {tool.description}
                                    </span>
                                  )}
                                </li>
                              ))}
                            </ol>
                          ) : (
                            <p className="text-sm text-muted-foreground">Keine Tools gefunden.</p>
                          )}
                        </CardContent>
                      </Card>
                    </section>

                    {probeResult.toml_snippet && (
                      <section className="flex flex-col gap-2">
                        <h3 className="text-sm font-semibold">{T.tomlSnippet}</h3>
                        <div className="relative">
                          <pre className="rounded-md border bg-muted px-4 py-3 font-mono text-xs whitespace-pre-wrap break-all">
                            {probeResult.toml_snippet}
                          </pre>
                          <button
                            type="button"
                            onClick={() => { void copySnippet(probeResult.toml_snippet!); }}
                            className="absolute right-2 top-2 rounded border bg-background px-2 py-0.5 text-xs hover:bg-muted"
                          >
                            {T.copySnippet}
                          </button>
                        </div>
                        <p className="text-xs text-muted-foreground">
                          {T.addHint.replace("{name}", name)}
                        </p>
                      </section>
                    )}

                    <button
                      type="button"
                      onClick={onClose}
                      className="self-start rounded-md border px-3 py-2 text-sm hover:bg-muted"
                    >
                      {T.close}
                    </button>
                  </div>
                ) : (
                  <div className="flex flex-col gap-3">
                    <div className="rounded-md border border-destructive/40 bg-destructive/10 px-4 py-3 text-sm text-destructive">
                      {probeResult.error ?? "Unbekannter Fehler"}
                    </div>
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={() => setStep(2)}
                        className="rounded-md border px-3 py-2 text-sm text-muted-foreground hover:bg-muted"
                      >
                        ← Zurück
                      </button>
                      <button
                        type="button"
                        onClick={() => { void runProbe(); }}
                        className="rounded-md bg-foreground px-3 py-2 text-sm font-medium text-background"
                      >
                        {T.retry}
                      </button>
                    </div>
                  </div>
                )
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
