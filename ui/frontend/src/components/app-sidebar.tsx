import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { BadgeCheck, BookOpen, ChevronDown, CircleDollarSign, Cpu, ExternalLink, FileText, FlaskConical, Globe, Info, Inbox, LayoutDashboard, Library, Radio, RotateCcw, Rows3, ScanEye, ScanSearch, Settings, ShieldAlert, ShieldBan, Sliders, Store, Waypoints, X } from "lucide-react";
import { de } from "@/i18n/de";
import { A043_NAME, A043_URL } from "@/lib/brand";
import { chainState } from "@/lib/chain";
import { own } from "@/lib/own";
import { routeHref, type Route, type RouteId } from "@/lib/safe-href";
import type { ConnState, Model } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";

interface NavItem { id: RouteId; icon: typeof Inbox }

interface NavGroup {
  label: string;
  items: NavItem[];
  defaultOpen?: boolean;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: "Monitor",
    defaultOpen: true,
    items: [
      { id: "overview", icon: LayoutDashboard },
      { id: "live", icon: Radio },
      { id: "sessions", icon: Rows3 },
    ],
  },
  {
    label: "Security",
    defaultOpen: true,
    items: [
      { id: "blocks", icon: ShieldBan },
      { id: "egress", icon: Globe },
      { id: "approvals", icon: BadgeCheck },
      { id: "inbox", icon: Inbox },
      { id: "quarantine", icon: ShieldAlert },
    ],
  },
  {
    label: "Policy",
    defaultOpen: false,
    items: [
      { id: "policy", icon: FileText },
      { id: "policy-editor", icon: Sliders },
      { id: "templates", icon: Library },
      { id: "policy-dryrun", icon: ScanSearch },
    ],
  },
  {
    label: "MCP Servers",
    defaultOpen: false,
    items: [
      { id: "servers", icon: Cpu },
      { id: "marketplace", icon: Store },
      { id: "playground", icon: FlaskConical },
    ],
  },
  {
    label: "Analytics",
    defaultOpen: false,
    items: [
      { id: "cost", icon: CircleDollarSign },
      { id: "pii", icon: ScanEye },
      { id: "replay", icon: RotateCcw },
      { id: "siem", icon: Waypoints },
    ],
  },
];

const BOTTOM_ITEMS: NavItem[] = [
  { id: "setup", icon: BookOpen },
  { id: "settings", icon: Settings },
];

interface Props {
  route: Route;
  model: Model | null;
  conn: ConnState;
  retryAt: number;
  inboxCount: number | null;
  manageEnabled: boolean;
  open: boolean;
  onClose(): void;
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

function NavGroup({ group, route, inboxCount, manageEnabled, onClose }: {
  group: NavGroup;
  route: Route;
  inboxCount: number | null;
  manageEnabled: boolean;
  onClose(): void;
}) {
  const hasActive = group.items.some(it =>
    route.id === it.id || (it.id === "sessions" && route.id === "session")
  );
  const [open, setOpen] = useState(group.defaultOpen || hasActive);

  // Auto-open group when navigating to one of its pages
  useEffect(() => { if (hasActive) setOpen(true); }, [hasActive]);

  const visibleItems = group.items.filter(it => {
    if (it.id === "inbox") return inboxCount !== null;
    if (it.id === "settings") return manageEnabled;
    return true;
  });
  if (visibleItems.length === 0) return null;

  return (
    <li>
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        className={cn(
          "flex w-full items-center justify-between rounded-sm px-2.5 py-1.5 text-left",
          "label-caps text-[10px] font-medium tracking-wider text-muted-foreground/50",
          "hover:text-muted-foreground/70 transition-colors",
        )}
        aria-expanded={open}
      >
        {group.label}
        <ChevronDown aria-hidden className={cn("size-3 transition-transform", open && "rotate-180")} />
      </button>
      <AnimatePresence initial={false}>
        {open && (
          <motion.ul
            initial={{ height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            exit={{ height: 0, opacity: 0 }}
            transition={{ duration: 0.22, ease: [0.4, 0, 0.2, 1] }}
            className="mt-0.5 flex flex-col gap-0.5 overflow-hidden"
          >
            {visibleItems.map(({ id, icon: Icon }) => {
              const current = route.id === id || (id === "sessions" && route.id === "session");
              return (
                <li key={id}>
                  <a
                    href={routeHref(id)}
                    aria-current={current ? "page" : undefined}
                    onClick={onClose}
                    className={cn(
                      "label-caps relative flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-[14px] text-muted-foreground transition-all duration-200 hover:bg-foreground/[0.06] hover:text-foreground hover:translate-x-0.5",
                      current && "bg-foreground/10 font-bold text-foreground",
                    )}
                  >
                    {current && (
                      <span aria-hidden className="absolute inset-y-1 left-0 w-[3px] rounded-full bg-primary" />
                    )}
                    <Icon aria-hidden className="size-4 shrink-0" />
                    <span className="flex-1 truncate">{de.nav[id]}</span>
                    {id === "inbox" && inboxCount !== null
                      ? <span className="rounded-md bg-primary px-1.5 text-xs text-primary-foreground tabular-nums">{inboxCount}</span>
                      : null}
                  </a>
                </li>
              );
            })}
          </motion.ul>
        )}
      </AnimatePresence>
    </li>
  );
}

export function AppSidebar({ route, model, conn, retryAt, inboxCount, manageEnabled, open, onClose }: Props) {
  const secs = useCountdown(retryAt, conn === "disconnected");
  const state = chainState(model);
  const logName = model?.source?.log_name || undefined;
  const policyName = model?.source ? model.source.policy_name : undefined;
  const kind = model?.origin?.kind;
  const connText = conn === "connected" ? de.source.connected
    : conn === "connecting" ? de.source.connecting
    : conn === "disconnected" ? de.source.disconnected(secs)
    : de.source.unauthorized;
  const dot = conn === "connected" ? "bg-ok" : conn === "connecting" ? "bg-muted-foreground" : "bg-bad";

  return (
    <>
      {open ? <div aria-hidden className="fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={onClose} /> : null}
      <aside
        id="sidebar"
        data-open={open}
        className={cn(
          "fixed inset-y-0 left-0 z-40 flex w-60 flex-col gap-4 border-r bg-card px-3 py-4 transition-transform",
          "max-lg:-translate-x-full max-lg:invisible data-[open=true]:max-lg:visible data-[open=true]:max-lg:translate-x-0",
          "lg:sticky lg:top-0 lg:z-10 lg:h-svh lg:translate-x-0 lg:shrink-0",
        )}
      >
        {/* Logo */}
        <div className="flex items-center justify-between px-2">
          <a href={routeHref("overview")} className="flex items-center gap-3 rounded-sm">
            <img src="/brand/a43-logo-sm.webp" alt={A043_NAME} width="73" height="26" className="brand-logo" />
            <span className="label-caps text-[17px] font-bold leading-none tracking-[0.12em]">{de.app.name}</span>
          </a>
          <Button variant="ghost" size="icon" className="lg:hidden" onClick={onClose} aria-label={de.nav.close}><X aria-hidden /></Button>
        </div>

        {/* Source card */}
        <section aria-labelledby="source-h" className="rounded-lg border border-border/40 bg-background/60 p-3">
          <h2 id="source-h" className="label-caps text-[10px] font-medium text-muted-foreground/60">{de.source.title}</h2>
          <p className="mt-1 truncate text-sm font-bold" title={logName}>{logName ?? (kind ? (own(de.source.kinds, kind) ?? de.source.log) : de.source.logUnknown)}</p>
          <p className="text-xs text-muted-foreground">{de.source.log}{kind ? `, ${own(de.source.kinds, kind) ?? kind}` : ""}</p>
          {policyName !== undefined ? (
            <p className="truncate text-xs text-muted-foreground" title={policyName ?? undefined}>{de.source.policy}: {policyName ?? de.source.noPolicy}</p>
          ) : null}
          <p className="mt-2 flex items-center gap-2 text-xs">
            <span aria-hidden className={cn("size-2 shrink-0 rounded-full transition-colors", dot, conn === "connecting" && "animate-pulse")} />
            <span role="status" aria-live="polite">{connText}</span>
          </p>
          <p className="mt-1 text-xs text-muted-foreground">{de.source.chain[state]}</p>
        </section>

        {/* Grouped nav */}
        <nav aria-label={de.nav.label} className="flex-1 overflow-y-auto">
          <ul className="flex flex-col gap-1">
            {NAV_GROUPS.map(group => (
              <NavGroup
                key={group.label}
                group={group}
                route={route}
                inboxCount={inboxCount}
                manageEnabled={manageEnabled}
                onClose={onClose}
              />
            ))}

            {/* Divider */}
            <li aria-hidden className="my-1 border-t border-border/40" />

            {/* Bottom standalone items */}
            {BOTTOM_ITEMS.filter(it => {
              if (it.id === "settings") return manageEnabled;
              return true;
            }).map(({ id, icon: Icon }) => {
              const current = route.id === id;
              return (
                <li key={id}>
                  <a
                    href={routeHref(id)}
                    aria-current={current ? "page" : undefined}
                    onClick={onClose}
                    className={cn(
                      "label-caps relative flex items-center gap-2.5 rounded-sm px-2.5 py-2 text-[14px] text-muted-foreground transition-all duration-200 hover:bg-foreground/[0.06] hover:text-foreground hover:translate-x-0.5",
                      current && "bg-foreground/10 font-bold text-foreground",
                    )}
                  >
                    {current && (
                      <span aria-hidden className="absolute inset-y-1 left-0 w-[3px] rounded-full bg-primary" />
                    )}
                    <Icon aria-hidden className="size-4 shrink-0" />
                    <span>{de.nav[id]}</span>
                  </a>
                </li>
              );
            })}
          </ul>
        </nav>

        {/* Footer */}
        <div className="flex flex-col gap-1 px-2 text-xs text-muted-foreground">
          <a href={routeHref("about")} onClick={onClose} aria-current={route.id === "about" ? "page" : undefined} className="label-caps flex items-center gap-1.5 rounded-sm text-[13px] text-foreground underline underline-offset-4 hover:bg-accent">
            <Info aria-hidden className="size-3" />
            {de.nav.about}
          </a>
          <a href={A043_URL} rel="noopener noreferrer" target="_blank" className="label-caps inline-flex items-center gap-1.5 rounded-sm text-[13px] text-foreground underline underline-offset-4 hover:bg-accent">
            {de.app.about}<ExternalLink aria-hidden className="size-3" /><span className="sr-only"> ({de.app.newTab})</span>
          </a>
        </div>
      </aside>
    </>
  );
}
