import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { BadgeCheck, BookOpen, CircleDollarSign, ExternalLink, FileText, FlaskConical, Globe, Inbox, LayoutDashboard, Library, MonitorSmartphone, Radio, RotateCcw, Rows3, ScanEye, ScanSearch, Server, Settings, Shield, ShieldAlert, ShieldBan, Sliders, Store, Terminal, Waypoints, X } from "lucide-react";
import { de } from "@/i18n/de";
import { A043_NAME, A043_URL } from "@/lib/brand";
import { formatInt } from "@/lib/format";
import { chainState } from "@/lib/chain";
import { own } from "@/lib/own";
import { routeHref, type Route, type RouteId } from "@/lib/safe-href";
import type { ConnState, Model } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

const NAV_GROUPS: { label: string; items: { id: RouteId; icon: typeof Inbox }[] }[] = [
  {
    label: "Overview",
    items: [
      { id: "overview", icon: LayoutDashboard },
      { id: "live", icon: Radio },
      { id: "sessions", icon: Rows3 },
    ],
  },
  {
    label: "Analyse",
    items: [
      { id: "blocks", icon: ShieldBan },
      { id: "egress", icon: Globe },
      { id: "pii", icon: ScanEye },
    ],
  },
  {
    label: "Gateway",
    items: [
      { id: "servers", icon: Server },
      { id: "clients", icon: MonitorSmartphone },
      { id: "policy", icon: FileText },
      { id: "policy-editor", icon: Sliders },
      { id: "compliance", icon: Shield },
    ],
  },
  {
    label: "Verwaltung",
    items: [
      { id: "approvals", icon: BadgeCheck },
      { id: "inbox", icon: Inbox },
      { id: "quarantine", icon: ShieldAlert },
    ],
  },
  {
    label: "Werkzeuge",
    items: [
      { id: "marketplace", icon: Store },
      { id: "siem", icon: Waypoints },
      { id: "cost", icon: CircleDollarSign },
      { id: "replay", icon: RotateCcw },
      { id: "playground", icon: FlaskConical },
      { id: "policy-dryrun", icon: ScanSearch },
      { id: "templates", icon: Library },
      { id: "setup", icon: BookOpen },
      { id: "service", icon: Terminal },
      { id: "settings", icon: Settings },
    ],
  },
];

interface Props {
  route: Route;
  model: Model | null;
  conn: ConnState;
  retryAt: number;
  inboxCount: number | null; // null: no inbox (the server runs without the inbox option)
  manageEnabled: boolean;
  open: boolean;
  onClose(): void;
}

function formatAgo(ts: number): string {
  const secs = Math.max(0, Math.floor(Date.now() / 1000) - ts);
  if (secs < 60) return "gerade eben";
  if (secs < 3600) return `${Math.floor(secs / 60)} Min.`;
  if (secs < 86400) return `${Math.floor(secs / 3600)} Std.`;
  return `${Math.floor(secs / 86400)} Tag${Math.floor(secs / 86400) === 1 ? "" : "e"}`;
}

function useCountdown(retryAt: number, active: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [active]);
  return Math.max(0, Math.ceil((retryAt - now) / 1000));
}

export function AppSidebar({ route, model, conn, retryAt, inboxCount, manageEnabled, open, onClose }: Props) {
  const secs = useCountdown(retryAt, conn === "disconnected");
  const state = chainState(model);
  // the names come from the model's `source`: file names only, already made visible and cut by the server
  const logName = model?.source?.log_name || undefined;
  const policyName = model?.source ? model.source.policy_name : undefined;
  const kind = model?.origin?.kind;
  const connText = conn === "connected" ? de.source.connected : conn === "connecting" ? de.source.connecting : conn === "disconnected" ? de.source.disconnected(secs) : de.source.unauthorized;
  const dot = conn === "connected" ? "bg-ok dot-pulse" : conn === "connecting" ? "bg-muted-foreground dot-blink" : "bg-bad";
  const openSessions = model?.sessions.filter((s) => s.state === "open").length ?? 0;
  const lastTs = model?.summary?.last_ts ?? null;

  return (
    <>
      <AnimatePresence>
        {open && (
          <motion.div
            aria-hidden
            className="fixed inset-0 z-30 bg-black/50 lg:hidden"
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={onClose}
          />
        )}
      </AnimatePresence>
      <aside
        id="sidebar"
        data-open={open}
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-64 flex-col gap-5 border-r bg-card px-3 py-4 transition-[transform] duration-300 ease-[cubic-bezier(0.16,1,0.3,1)]",
          "max-lg:-translate-x-full max-lg:invisible data-[open=true]:max-lg:visible data-[open=true]:max-lg:translate-x-0",
          "lg:sticky lg:top-0 lg:z-10 lg:h-svh lg:translate-x-0 lg:shrink-0",
        )}
      >
        <div className="flex items-center justify-between px-2">
          <a href={routeHref("overview")} className="flex items-center gap-3 rounded-sm">
            <img src="/brand/a43-logo-sm.webp" alt={A043_NAME} width="73" height="26" className="brand-logo" />
            <span className="label-caps text-[17px] font-bold leading-none tracking-[0.12em]">{de.app.name}</span>
          </a>
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={onClose} aria-label={de.nav.close}><X aria-hidden /></Button>
        </div>

        <section aria-labelledby="source-h" className="rounded-lg border bg-background p-3">
          <h2 id="source-h" className="label-caps text-[13px] font-medium text-muted-foreground">{de.source.title}</h2>
          <p className="mt-1 truncate text-sm font-bold" title={logName}>{logName ?? (kind ? (own(de.source.kinds, kind) ?? de.source.log) : de.source.logUnknown)}</p>
          <p className="text-xs text-muted-foreground">{de.source.log}{kind ? `, ${own(de.source.kinds, kind) ?? kind}` : ""}</p>
          {policyName !== undefined ? (
            <p className="truncate text-xs text-muted-foreground" title={policyName ?? undefined}>{de.source.policy}: {policyName ?? de.source.noPolicy}</p>
          ) : null}
          <p className="mt-2 flex items-center gap-2 text-xs">
            <span aria-hidden className={cn("size-2 shrink-0 rounded-full", dot)} />
            <span role="status" aria-live="polite">{connText}</span>
          </p>
          <p className="mt-1 text-xs text-muted-foreground">{de.source.chain[state]}</p>
          {model ? (
            <div className="mt-2 flex flex-col gap-0.5 border-t border-border pt-2">
              <p className="text-xs tabular-nums">
                <span className="font-medium text-foreground">{openSessions}</span>
                <span className="text-muted-foreground"> offen · </span>
                <span className="font-medium text-foreground">{formatInt(model.summary.calls)}</span>
                <span className="text-muted-foreground"> Aufrufe · </span>
                <span className={cn("font-medium", model.summary.blocked > 0 ? "text-bad" : "text-foreground")}>{formatInt(model.summary.blocked)}</span>
                <span className="text-muted-foreground"> blocked</span>
              </p>
              {lastTs !== null ? (
                <p className="text-xs text-muted-foreground">Last activity: {formatAgo(lastTs)}</p>
              ) : null}
            </div>
          ) : null}
        </section>

        <nav aria-label={de.nav.label} className="flex-1 overflow-y-auto">
          <ul className="flex flex-col gap-4">
            {NAV_GROUPS.map((group) => {
              const visible = group.items.filter((it) => {
                if (it.id === "inbox") return inboxCount !== null;
                if (it.id === "settings") return manageEnabled;
                return true;
              });
              if (visible.length === 0) return null;
              return (
                <li key={group.label}>
                  <p className="label-caps mb-1.5 px-2.5 text-[11px] font-medium text-muted-foreground/50">{group.label}</p>
                  <ul className="flex flex-col gap-0.5">
                    {visible.map(({ id, icon: Icon }) => {
                      const current = route.id === id || (id === "sessions" && route.id === "session");
                      return (
                        <li key={id}>
                          <a
                            href={routeHref(id)}
                            aria-current={current ? "page" : undefined}
                            onClick={onClose}
                            className={cn(
                              "label-caps relative flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[14px] text-muted-foreground transition-colors hover:bg-accent/60 hover:text-accent-foreground",
                              current && "bg-accent font-bold text-accent-foreground",
                            )}
                          >
                            {current && <span aria-hidden className="absolute left-0 top-1/2 h-4 w-0.5 -translate-y-1/2 rounded-r bg-foreground" />}
                            <Icon aria-hidden className="size-4" />
                            <span className="flex-1">{de.nav[id]}</span>
                            {id === "inbox" && inboxCount !== null ? <span className="rounded-md bg-primary px-1.5 text-xs text-primary-foreground tabular-nums"><span className="sr-only">{de.nav.inboxOpen} </span>{inboxCount}</span> : null}
                          </a>
                        </li>
                      );
                    })}
                  </ul>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="flex flex-col gap-1 px-2 text-xs text-muted-foreground">
          <p>{de.app.version}</p>
          <a href={routeHref("about")} onClick={onClose} aria-current={route.id === "about" ? "page" : undefined} className="label-caps rounded-sm text-[13px] text-foreground underline underline-offset-4 hover:bg-accent">{de.nav.about}</a>
          <a href={A043_URL} rel="noopener noreferrer" target="_blank" className="label-caps inline-flex items-center gap-1.5 rounded-sm text-[13px] text-foreground underline underline-offset-4 hover:bg-accent">
            {de.app.about}<ExternalLink aria-hidden className="size-3" /><span className="sr-only"> ({de.app.newTab})</span>
          </a>
        </div>
      </aside>
    </>
  );
}
