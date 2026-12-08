// Clients page: AI-client apps detected on this machine + manually added custom clients.
import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { CheckCircle2, CircleOff, Cpu, Loader2, Minus, Plus, RefreshCw, ShieldAlert, ShieldCheck, ShieldOff, Trash2 } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import type { ClientConfig, ClientInfo } from "@/lib/types";
import { readCustomClients, writeCustomClients, type StoredCustomClient } from "@/lib/prefs";
import { NetError } from "@/lib/api";
import { cn } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { PageIntro } from "@/components/bits";

const S = de.clientsPage;

// ── Custom client type alias ──────────────────────────────────────────────────

type CustomClient = StoredCustomClient;

// ── Status helpers ────────────────────────────────────────────────────────────

function routingStatus(info: ClientInfo): "none" | "partial" | "full" | "empty" | "not_installed" {
  const existing = info.configs.filter((c) => c.exists);
  if (existing.length === 0) return "not_installed";
  const total = existing.reduce((s, c) => s + c.total_servers, 0);
  if (total === 0) return "empty";
  const gw = existing.reduce((s, c) => s + c.gateway_servers, 0);
  if (gw === 0) return "none";
  if (gw >= total) return "full";
  return "partial";
}

function cfgStatus(cfg: ClientConfig | null): "unknown" | "not_found" | "no_servers" | "full" | "partial" | "none" {
  if (!cfg) return "unknown";
  if (!cfg.exists) return "not_found";
  if (cfg.total_servers === 0) return "no_servers";
  if (cfg.gateway_servers >= cfg.total_servers) return "full";
  if (cfg.gateway_servers > 0) return "partial";
  return "none";
}

// ── Client icons ─────────────────────────────────────────────────────────────

function ClaudeIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" className={className} aria-hidden>
      <circle cx="16" cy="16" r="16" fill="#D97757" fillOpacity="0.15" />
      <text x="16" y="21" textAnchor="middle" fontSize="16" fontWeight="700" fill="#D97757" fontFamily="sans-serif">C</text>
    </svg>
  );
}

function CursorIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" className={className} aria-hidden>
      <circle cx="16" cy="16" r="16" fill="#6366F1" fillOpacity="0.15" />
      <text x="16" y="21" textAnchor="middle" fontSize="14" fontWeight="700" fill="#6366F1" fontFamily="sans-serif">Cr</text>
    </svg>
  );
}

function VSCodeIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" className={className} aria-hidden>
      <circle cx="16" cy="16" r="16" fill="#007ACC" fillOpacity="0.15" />
      <text x="16" y="21" textAnchor="middle" fontSize="13" fontWeight="700" fill="#007ACC" fontFamily="sans-serif">VS</text>
    </svg>
  );
}

function ClientIcon({ id, className }: { id: string; className?: string }) {
  if (id === "claude-desktop" || id === "claude-code") return <ClaudeIcon className={className} />;
  if (id === "cursor") return <CursorIcon className={className} />;
  if (id === "vscode") return <VSCodeIcon className={className} />;
  return <Cpu className={cn("size-8 shrink-0 text-muted-foreground", className)} aria-hidden />;
}

// ── Status badge ──────────────────────────────────────────────────────────────

function StatusBadge({ status }: { status: ReturnType<typeof routingStatus> }) {
  if (status === "not_installed") return <Badge variant="muted"><CircleOff aria-hidden className="size-3" />{S.notInstalled}</Badge>;
  if (status === "empty") return <Badge variant="muted"><Minus aria-hidden className="size-3" />{S.noServers}</Badge>;
  if (status === "full") return <Badge variant="ok"><ShieldCheck aria-hidden className="size-3" />{S.fullyRouted}</Badge>;
  if (status === "partial") return <Badge variant="warn"><ShieldAlert aria-hidden className="size-3" />{S.partiallyRouted}</Badge>;
  return <Badge variant="bad"><ShieldOff aria-hidden className="size-3" />{S.notRouted}</Badge>;
}

// ── Config file row ───────────────────────────────────────────────────────────

function ConfigRow({ cfg }: { cfg: ClientConfig }) {
  const filename = cfg.path.replace(/\\/g, "/").split("/").pop() ?? cfg.path;
  const dirPart = cfg.path.replace(/\\/g, "/").split("/").slice(0, -1).join("/").replace(/^\/(Users|home)\/[^/]+/, "~");
  const allRouted = cfg.total_servers > 0 && cfg.gateway_servers >= cfg.total_servers;
  const noneRouted = cfg.total_servers > 0 && cfg.gateway_servers === 0;

  return (
    <div className={cn("flex flex-col gap-0.5 rounded-lg border px-3 py-2 text-xs",
      !cfg.exists ? "border-dashed opacity-50" : "border-border/60"
    )}>
      <div className="flex items-center gap-2">
        {cfg.exists
          ? <CheckCircle2 className="size-3.5 shrink-0 text-ok" aria-hidden />
          : <CircleOff className="size-3.5 shrink-0 text-muted-foreground" aria-hidden />}
        <span className="font-mono font-medium truncate" title={cfg.path}>{filename}</span>
        {cfg.exists && !cfg.readable && (
          <Badge variant="bad" className="ml-auto shrink-0">{S.notReadable}</Badge>
        )}
        {cfg.exists && cfg.readable && cfg.total_servers > 0 && (
          <span className={cn("ml-auto shrink-0 tabular-nums",
            allRouted ? "text-ok" : noneRouted ? "text-bad" : "text-warn"
          )}>
            {S.gatewayServers(cfg.gateway_servers, cfg.total_servers)}
          </span>
        )}
        {cfg.exists && cfg.readable && cfg.total_servers === 0 && (
          <span className="ml-auto shrink-0 text-muted-foreground">{S.noServers}</span>
        )}
      </div>
      <span className="pl-5 text-muted-foreground truncate">{dirPart}</span>
    </div>
  );
}

// ── Auto-detected client card ─────────────────────────────────────────────────

function ClientCard({ info, index }: { info: ClientInfo; index: number }) {
  const status = routingStatus(info);
  const existing = info.configs.filter((c) => c.exists);
  const total = existing.reduce((s, c) => s + c.total_servers, 0);

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, delay: index * 0.05, ease: "easeOut" }}
    >
      <Card className={cn("flex flex-col gap-3 p-4",
        status === "not_installed" && "opacity-60"
      )}>
        <div className="flex items-center gap-3">
          <ClientIcon id={info.id} className="size-8 shrink-0 rounded-lg" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-semibold text-sm">{info.name}</span>
              <StatusBadge status={status} />
            </div>
            {total > 0 && (
              <p className="text-xs text-muted-foreground mt-0.5">{S.servers(total)}</p>
            )}
          </div>
        </div>
        {info.configs.length > 0 && (
          <div className="flex flex-col gap-1.5">
            {info.configs.map((cfg) => (
              <ConfigRow key={cfg.path} cfg={cfg} />
            ))}
          </div>
        )}
      </Card>
    </motion.div>
  );
}

// ── Custom client card ────────────────────────────────────────────────────────

function CustomClientCard({
  client, cfg, scanning, scanError, onRemove, index,
}: {
  client: CustomClient;
  cfg: ClientConfig | null;
  scanning: boolean;
  scanError: boolean;
  onRemove(): void;
  index: number;
}) {
  const st = cfgStatus(cfg);

  const badge = () => {
    if (scanning) return <Badge variant="muted"><Loader2 className="size-3 animate-spin" aria-hidden />{S.scanning}</Badge>;
    if (!client.configPath) return null;
    if (scanError) return <Badge variant="bad"><CircleOff className="size-3" aria-hidden />{S.scanFailed}</Badge>;
    if (st === "not_found") return <Badge variant="muted"><CircleOff className="size-3" aria-hidden />{S.notInstalled}</Badge>;
    if (st === "no_servers") return <Badge variant="muted"><Minus className="size-3" aria-hidden />{S.noServers}</Badge>;
    if (st === "full") return <Badge variant="ok"><ShieldCheck className="size-3" aria-hidden />{S.fullyRouted}</Badge>;
    if (st === "partial") return <Badge variant="warn"><ShieldAlert className="size-3" aria-hidden />{S.partiallyRouted}</Badge>;
    if (st === "none") return <Badge variant="bad"><ShieldOff className="size-3" aria-hidden />{S.notRouted}</Badge>;
    return null;
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, delay: index * 0.04, ease: "easeOut" }}
    >
      <Card className="flex flex-col gap-3 p-4">
        <div className="flex items-start gap-3">
          <ClientIcon id="custom" className="mt-0.5" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-semibold text-sm">{client.name}</span>
              {badge()}
            </div>
            {client.description && (
              <p className="text-xs text-muted-foreground mt-0.5">{client.description}</p>
            )}
          </div>
          <Button variant="ghost" size="icon" className="size-7 shrink-0 text-muted-foreground hover:text-bad" onClick={onRemove} aria-label={S.removeCustom}>
            <Trash2 className="size-3.5" aria-hidden />
          </Button>
        </div>
        {client.configPath && cfg && (
          <ConfigRow cfg={cfg} />
        )}
        {client.configPath && !cfg && !scanning && (
          <div className="rounded-lg border border-dashed px-3 py-2 text-xs text-muted-foreground font-mono truncate">
            {client.configPath}
          </div>
        )}
      </Card>
    </motion.div>
  );
}

// ── Add custom client form ────────────────────────────────────────────────────

function AddCustomForm({ onAdd, onCancel }: { onAdd(c: CustomClient): void; onCancel(): void }) {
  const [name, setName] = useState("");
  const [desc, setDesc] = useState("");
  const [path, setPath] = useState("");
  const [nameErr, setNameErr] = useState(false);
  const [pathErr, setPathErr] = useState(false);
  const nameRef = useRef<HTMLInputElement>(null);

  useEffect(() => { nameRef.current?.focus(); }, []);

  const submit = () => {
    if (!name.trim()) { setNameErr(true); nameRef.current?.focus(); return; }
    const p = path.trim();
    if (p && !p.startsWith("/") && !p.startsWith("~")) { setPathErr(true); return; }
    onAdd({ id: String(Date.now()), name: name.trim(), description: desc.trim(), configPath: p });
  };

  const inputCls = "w-full rounded-lg border border-border/70 bg-background px-3 py-1.5 text-sm outline-none focus:border-primary/60 focus:ring-2 focus:ring-primary/20 transition";

  return (
    <motion.div initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.14 }}>
      <Card className="p-4">
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1">
            <label className="text-xs font-medium text-muted-foreground">{S.customName} *</label>
            <input
              ref={nameRef}
              value={name}
              onChange={(e) => { setName(e.target.value); setNameErr(false); }}
              placeholder={S.customNamePlaceholder}
              className={cn(inputCls, nameErr && "border-bad/60 focus:border-bad/60 focus:ring-bad/20")}
            />
            {nameErr && <p className="text-xs text-bad">{S.nameRequired}</p>}
          </div>
          <div className="flex flex-col gap-1">
            <label className="text-xs font-medium text-muted-foreground">{S.customDesc}</label>
            <input value={desc} onChange={(e) => setDesc(e.target.value)} placeholder={S.customDescPlaceholder} className={inputCls} />
          </div>
          <div className="flex flex-col gap-1">
            <label className="text-xs font-medium text-muted-foreground">{S.customPath}</label>
            <input value={path} onChange={(e) => { setPath(e.target.value); setPathErr(false); }} placeholder={S.customPathPlaceholder} className={cn(inputCls, "font-mono text-xs", pathErr && "border-bad/60 focus:border-bad/60 focus:ring-bad/20")} />
            {pathErr ? <p className="text-xs text-bad">{S.pathInvalid}</p> : <p className="text-xs text-muted-foreground">{S.customPathNote}</p>}
          </div>
          <div className="flex gap-2 justify-end">
            <Button type="button" variant="ghost" size="sm" onClick={onCancel}>{S.cancel}</Button>
            <Button type="button" size="sm" onClick={submit}>{S.addBtn}</Button>
          </div>
        </div>
      </Card>
    </motion.div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────

export function ClientsPage({ d }: { d: Dashboard }) {
  const [clients, setClients] = useState<ClientInfo[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // custom clients: start from localStorage, then try to load from backend
  const [custom, setCustom] = useState<CustomClient[]>(() => readCustomClients());
  const [showForm, setShowForm] = useState(false);
  // scanned results for custom clients: id → ClientConfig | null
  const [customCfgs, setCustomCfgs] = useState<Record<string, ClientConfig | null>>({});
  const [scanning, setScanning] = useState<Record<string, boolean>>({});
  const [scanErrors, setScanErrors] = useState<Record<string, boolean>>({});

  // scan a custom client's config path
  const scanCustomPath = (c: CustomClient) => {
    if (!c.configPath) return;
    setScanning((s) => ({ ...s, [c.id]: true }));
    setScanErrors((e) => ({ ...e, [c.id]: false }));
    d.transport
      .checkClientPath(c.configPath)
      .then((cfg) => setCustomCfgs((prev) => ({ ...prev, [c.id]: cfg })))
      .catch(() => { setCustomCfgs((prev) => ({ ...prev, [c.id]: null })); setScanErrors((e) => ({ ...e, [c.id]: true })); })
      .finally(() => setScanning((s) => ({ ...s, [c.id]: false })));
  };

  // On mount: try to load custom clients from backend (overrides localStorage if successful)
  useEffect(() => {
    d.transport.loadCustomClients()
      .then((list) => {
        setCustom(list as CustomClient[]);
        writeCustomClients(list as CustomClient[]);
        (list as CustomClient[]).forEach(scanCustomPath);
      })
      .catch(() => {
        // backend not available (no --policy): fall back to localStorage
        custom.forEach(scanCustomPath);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const load = () => {
    setLoading(true);
    setError(null);
    d.transport
      .clients()
      .then((data) => { setClients(data.clients); setLoading(false); })
      .catch((err: unknown) => {
        const status = err instanceof NetError ? err.status : 0;
        setError(`${S.error} (${status})`);
        setLoading(false);
      });
  };

  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const addCustom = (c: CustomClient) => {
    const next = [...custom, c];
    setCustom(next);
    writeCustomClients(next);
    void d.transport.saveCustomClients(next).catch(() => {});
    setShowForm(false);
    scanCustomPath(c);
  };

  const removeCustom = (id: string) => {
    const next = custom.filter((c) => c.id !== id);
    setCustom(next);
    writeCustomClients(next);
    void d.transport.saveCustomClients(next).catch(() => {});
    setCustomCfgs((prev) => { const n = { ...prev }; delete n[id]; return n; });
    setScanErrors((prev) => { const n = { ...prev }; delete n[id]; return n; });
  };

  return (
    <div className="flex flex-col gap-6">
      {/* header */}
      <div className="flex items-center justify-between gap-4">
        <PageIntro>{S.intro}</PageIntro>
        <Button variant="ghost" size="sm" onClick={load} disabled={loading} aria-label={S.reload}>
          <RefreshCw className={cn("size-4", loading && "animate-spin")} aria-hidden />
        </Button>
      </div>

      {/* auto-detected clients */}
      {loading && !clients && (
        <p className="text-sm text-muted-foreground animate-pulse">{S.loading}</p>
      )}
      {error && !loading && (
        <p className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">{error}</p>
      )}
      {clients && (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {clients.map((info, i) => (
            <ClientCard key={info.id} info={info} index={i} />
          ))}
        </div>
      )}

      {/* custom clients section */}
      <div className="flex flex-col gap-3">
        <div className="flex items-center justify-between gap-4">
          <div className="flex flex-col gap-0.5">
            <h2 className="text-sm font-semibold">{S.customSection}</h2>
            <p className="text-xs text-muted-foreground max-w-xl">{S.customSectionNote}</p>
          </div>
          {!showForm && (
            <Button variant="outline" size="sm" onClick={() => setShowForm(true)}>
              <Plus className="size-3.5" aria-hidden />{S.addCustom}
            </Button>
          )}
        </div>

        <AnimatePresence>
          {showForm && (
            <AddCustomForm
              onAdd={addCustom}
              onCancel={() => setShowForm(false)}
            />
          )}
        </AnimatePresence>

        {custom.length === 0 && !showForm && (
          <p className="text-sm text-muted-foreground">{S.customEmpty}</p>
        )}

        {custom.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            {custom.map((c, i) => (
              <CustomClientCard
                key={c.id}
                client={c}
                cfg={customCfgs[c.id] ?? null}
                scanning={!!scanning[c.id]}
                scanError={!!scanErrors[c.id]}
                onRemove={() => removeCustom(c.id)}
                index={i}
              />
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
