import { useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { AppSidebar } from "@/components/app-sidebar";
import { LabelPatternDefs } from "@/components/label-strip";
import { PageHeader } from "@/components/page-header";
import { SeriesPatternDefs } from "@/components/series-patterns";
import { CardSkeleton, ErrorNotice, InfoNotice } from "@/components/states";
import { useDashboard, type Dashboard } from "@/hooks/use-dashboard";
import { useRoute } from "@/hooks/use-route";
import { useTheme } from "@/hooks/use-theme";
import { de } from "@/i18n/de";
import type { Transport } from "@/lib/api";
import { shortSid } from "@/lib/format";
import { pageTitle } from "@/lib/title";
import type { Route } from "@/lib/safe-href";
import { ToastProvider } from "@/components/toast";
import { PolicyAiFloat } from "@/components/policy-ai-float";
import { AboutPage } from "@/pages/about";
import { HealthPage } from "@/pages/health";
import { InboxPage } from "@/pages/inbox";
import { LivePage } from "@/pages/live";
import { ApprovalsPage, BlocksPage, EgressPage, QuarantinePage } from "@/pages/lists";
import { OverviewPage } from "@/pages/overview";
import { PolicyPage } from "@/pages/policy";
import { ServerDetailPage } from "@/pages/server-detail";
import { SessionPage } from "@/pages/session";
import { SessionsPage } from "@/pages/sessions";
import { SetupPage } from "@/pages/setup";
import { SettingsPage } from "@/pages/settings";
import { PlaygroundPage } from "@/pages/playground";
import { PolicyDryRunPage } from "@/pages/policy-dryrun";
import { CostPage } from "@/pages/cost";
import { TemplatesPage } from "@/pages/templates";
import { PiiPage } from "@/pages/pii";
import { ReplayPage } from "@/pages/replay";
import { PolicyEditorPage } from "@/pages/policy-editor";
import { MarketplacePage } from "@/pages/marketplace";
import { SiemPage } from "@/pages/siem";
import { PolicyAiPage } from "@/pages/policy-ai";
import { ServersPage } from "@/pages/servers";
import { ClientsPage } from "@/pages/clients";
import { CompliancePage } from "@/pages/compliance";
import { ServicePage } from "@/pages/service";

function Page({ d, route }: { d: Dashboard; route: Route }) {
  switch (route.id) {
    case "overview": return <OverviewPage d={d} />;
    case "live": return <LivePage d={d} />;
    case "sessions": return <SessionsPage d={d} />;
    case "session": return <SessionPage d={d} sid={route.sid} anchor={route.anchor} />;
    case "blocks": return <BlocksPage d={d} />;
    case "egress": return <EgressPage d={d} />;
    case "approvals": return <ApprovalsPage d={d} />;
    case "quarantine": return <QuarantinePage d={d} />;
    case "policy": return <PolicyPage d={d} />;
    case "inbox": return <InboxPage d={d} />;
    case "settings": return <SettingsPage d={d} />;
    case "setup": return <SetupPage d={d} />;
    case "playground": return <PlaygroundPage d={d} />;
    case "policy-dryrun": return <PolicyDryRunPage d={d} />;
    case "cost": return <CostPage />;
    case "templates": return <TemplatesPage d={d} />;
    case "pii": return <PiiPage d={d} />;
    case "replay": return <ReplayPage d={d} />;
    case "policy-editor": return <PolicyEditorPage d={d} />;
    case "marketplace": return <MarketplacePage />;
    case "siem": return <SiemPage d={d} />;
    case "policy-ai": return <PolicyAiPage d={d} />;
    case "health": return <HealthPage />;
    case "server": return <ServerDetailPage d={d} serverName={route.name} />;
    case "servers": return <ServersPage d={d} />;
    case "clients": return <ClientsPage d={d} />;
    case "compliance": return <CompliancePage d={d} />;
    case "service": return <ServicePage d={d} />;
    case "about": return <AboutPage d={d} />;
  }
}

/** What every page has: the note that the page also writes (with --inbox), the error of the model and
 * "what this dashboard does not prove". A model that cannot be read shows nothing of itself. */
function Frame({ d, route }: { d: Dashboard; route: Route }) {
  const unreadable = !!d.modelError && !d.model;
  return (
    <div className="flex flex-col gap-4">
      {!d.model && !unreadable ? <CardSkeleton lines={1} /> : null}
      {d.inbox.enabled ? (
        <div role="note" className="rounded-xl border border-warn/40 bg-warn-bg px-4 py-3 text-sm text-warn">
          <p className="font-semibold">{de.inbox.banner.title}</p>
          <p>{de.inbox.banner.body}</p>
        </div>
      ) : null}
      {d.modelError ? <ErrorNotice failure={d.modelError} onRetry={d.reload} /> : null}
      {d.model && d.model.summary.sessions === 0 && route.id === "overview" ? <InfoNotice>{de.states.emptyLog}</InfoNotice> : null}
      {unreadable ? null : <Page d={d} route={route} />}
    </div>
  );
}

export default function App({ transport, mock }: { transport?: Transport; mock?: string }) {
  const route = useRoute();
  const d = useDashboard(transport, mock !== undefined, route.id === "overview"); // only the overview reads the statistics
  const [theme, setTheme] = useTheme();
  const [menu, setMenu] = useState(false);
  const main = useRef<HTMLElement>(null);

  // a new view: close the phone menu, put the keyboard focus on the page (not on the first link of the menu). An anchor
  // of the same session moves the focus to its row (the session page does that), not to the page.
  const first = useRef(true);
  const key = route.id === "session" ? `session:${route.sid}` : route.id;
  useEffect(() => {
    setMenu(false);
    if (first.current) { first.current = false; return; }
    if (route.id === "session" && route.anchor) return;
    main.current?.focus({ preventScroll: false });
    // route.anchor is not a dependency on purpose: only a new view moves the focus
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  useEffect(() => { document.title = pageTitle(route); }, [route]);
  const menuBtn = useRef<HTMLElement | null>(null);
  useEffect(() => {
    if (!menu) return;
    menuBtn.current = document.activeElement as HTMLElement | null;
    document.querySelector<HTMLElement>("#sidebar nav a")?.focus(); // keyboard focus moves into the opened menu
    const on = (e: KeyboardEvent) => { if (e.key === "Escape") { setMenu(false); menuBtn.current?.focus(); } };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, [menu]);

  const title = route.id === "session" ? `${de.pages.session} ${shortSid(route.sid)}` : route.id === "server" ? `${de.pages.server} ${route.name}` : de.pages[route.id];
  const overview = route.id === "overview";

  return (
    <ToastProvider>
      <div className="flex min-h-svh">
        <a href="#main" className="sr-only z-50 rounded-md bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:left-2 focus:top-2">{de.app.skip}</a>
        <LabelPatternDefs />
        <SeriesPatternDefs />
        <AppSidebar route={route} model={d.model} conn={d.conn} retryAt={d.retryAt} inboxCount={d.inbox.enabled ? d.inbox.requests.length : null} manageEnabled={d.manageEnabled} open={menu} onClose={() => setMenu(false)} />
        <div className="flex min-w-0 flex-1 flex-col">
          <PageHeader
            title={title} showFilters={overview} range={d.range} onRange={d.setRange} rangeInvalid={!d.resolved.valid} rangeClamped={d.resolved.clamped}
            profile={d.profile} profiles={d.profiles} onProfile={d.setProfile} theme={theme} onTheme={setTheme} onMenu={() => setMenu((v) => !v)} menuOpen={menu}
          />
          <main id="main" ref={main} tabIndex={-1} className="flex-1 px-4 py-5 outline-none lg:px-8">
            <div className="mx-auto flex max-w-[1400px] flex-col gap-4">
              {mock !== undefined ? <InfoNotice>{de.states.mockBanner}</InfoNotice> : null}
              {d.fatal ? (
                <p role="alert" className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">{d.fatal}</p>
              ) : (
                <AnimatePresence mode="wait" initial={false}>
                  <motion.div
                    key={key}
                    initial={{ opacity: 0, y: 14 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -8 }}
                    transition={{ duration: 0.25, ease: [0.4, 0, 0.2, 1] }}
                  >
                    <Frame d={d} route={route} />
                  </motion.div>
                </AnimatePresence>
              )}
            </div>
          </main>
        </div>
      </div>
      <PolicyAiFloat d={d} />
    </ToastProvider>
  );
}
