import { useEffect, useRef, useState } from "react";
import { AppSidebar } from "@/components/app-sidebar";
import { LabelPatternDefs } from "@/components/label-strip";
import { PageHeader } from "@/components/page-header";
import { InfoNotice } from "@/components/states";
import { useDashboard } from "@/hooks/use-dashboard";
import { useRoute } from "@/hooks/use-route";
import { useTheme } from "@/hooks/use-theme";
import { de } from "@/i18n/de";
import type { Transport } from "@/lib/api";
import { OverviewPage } from "@/pages/overview";
import { PlaceholderPage } from "@/pages/placeholder";

export default function App({ transport, mock }: { transport?: Transport; mock?: string }) {
  const d = useDashboard(transport, mock !== undefined);
  const route = useRoute();
  const [theme, setTheme] = useTheme();
  const [menu, setMenu] = useState(false);
  const main = useRef<HTMLElement>(null);

  // a new view: close the phone menu, put the keyboard focus on the page (not on the first link of the menu)
  const first = useRef(true);
  useEffect(() => {
    setMenu(false);
    if (first.current) { first.current = false; return; }
    main.current?.focus({ preventScroll: false });
  }, [route.id]);
  const menuBtn = useRef<HTMLElement | null>(null);
  useEffect(() => {
    if (!menu) return;
    menuBtn.current = document.activeElement as HTMLElement | null;
    document.querySelector<HTMLElement>("#sidebar nav a")?.focus(); // keyboard focus moves into the opened menu
    const on = (e: KeyboardEvent) => { if (e.key === "Escape") { setMenu(false); menuBtn.current?.focus(); } };
    window.addEventListener("keydown", on);
    return () => window.removeEventListener("keydown", on);
  }, [menu]);

  const title = route.id === "session" ? de.pages.session : de.pages[route.id];
  const overview = route.id === "overview";

  return (
    <div className="flex min-h-svh">
      <a href="#main" className="sr-only z-50 rounded-md bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:left-2 focus:top-2">{de.app.skip}</a>
      <LabelPatternDefs />
      <AppSidebar route={route} model={d.model} conn={d.conn} retryAt={d.retryAt} inboxPending={d.inboxPending} open={menu} onClose={() => setMenu(false)} />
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
            ) : overview ? (
              <OverviewPage d={d} />
            ) : (
              <PlaceholderPage />
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
