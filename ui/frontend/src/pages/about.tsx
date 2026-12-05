// "Über das Projekt": fixed texts (de.ts) plus the version that /api/v1/health reports (shown as text, cut short).
import { useEffect, useState } from "react";
import { ExternalLink } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { A043_NAME, A043_URL } from "@/lib/brand";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Kv } from "@/components/bits";
import { cn } from "@/lib/utils";

const A = de.aboutPage;

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <Card aria-labelledby={id}>
      <CardHeader><CardTitle id={id}>{title}</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-2 text-sm">{children}</CardContent>
    </Card>
  );
}

const ROLE_COLORS: Record<string, string> = {
  admin: "bg-blue-500/15 text-blue-400",
  approver: "bg-amber-500/15 text-amber-500",
  viewer: "bg-muted text-muted-foreground",
};

const ROLE_LABELS: Record<string, string> = {
  admin: A.roleAdmin,
  approver: A.roleApprover,
  viewer: A.roleViewer,
};

const ROLE_DESCS: Record<string, string> = {
  admin: A.roleAdminDesc,
  approver: A.roleApproverDesc,
  viewer: A.roleViewerDesc,
};

export function AboutPage({ d }: { d: Dashboard }) {
  const [version, setVersion] = useState<string | null | undefined>(undefined); // undefined: asking; null: not known
  const [role, setRole] = useState<string | null | undefined>(undefined); // undefined: asking; null: not known
  useEffect(() => {
    let live = true;
    d.transport.health().then(
      (h) => {
        if (live) {
          setVersion(typeof h?.version === "string" && h.version !== "" ? h.version.slice(0, 40) : null);
          setRole(typeof h?.role === "string" && h.role !== "" ? h.role : null);
        }
      },
      () => { if (live) { setVersion(null); setRole(null); } },
    );
    return () => { live = false; };
  }, [d.transport]);

  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <Section id="about-what" title={A.whatTitle}><p>{A.what}</p></Section>
      <Section id="about-version" title={A.versionTitle}>
        <dl><Kv k={A.versionLabel}>{version === undefined ? "…" : version ?? A.versionUnknown}</Kv></dl>
      </Section>
      <Section id="about-access" title={A.accessTitle}>
        <dl>
          <Kv k={A.currentRole}>
            {role === undefined ? (
              <span>…</span>
            ) : role === null ? (
              <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium", ROLE_COLORS.viewer)}>{A.roleUnknown}</span>
            ) : (
              <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium", ROLE_COLORS[role] ?? ROLE_COLORS.viewer)}>
                {ROLE_LABELS[role] ?? role}
              </span>
            )}
          </Kv>
        </dl>
        <div className="mt-1 flex flex-col gap-1 text-xs text-muted-foreground">
          {(["admin", "approver", "viewer"] as const).map((r) => (
            <div key={r} className="flex items-center gap-2">
              <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium shrink-0", ROLE_COLORS[r])}>{ROLE_LABELS[r]}</span>
              <span>{ROLE_DESCS[r]}</span>
            </div>
          ))}
        </div>
      </Section>
      <Section id="about-by" title={A.byTitle}>
        <p>
          {A.by}{" "}
          <a href={A043_URL} rel="noopener noreferrer" target="_blank" className="inline-flex items-center gap-1.5 rounded-sm font-semibold underline underline-offset-4 hover:bg-accent">
            {A.byLink} ({A043_NAME})<ExternalLink aria-hidden className="size-3" /><span className="sr-only"> ({de.app.newTab})</span>
          </a>
        </p>
      </Section>
      <Section id="about-brand" title={A.brandTitle}><p>{A.brand}</p></Section>
      <Section id="about-license" title={A.licenseTitle}><p>{A.license(A.shippedDirect, A.shippedTransitive)}</p></Section>
      <Section id="about-limits" title={A.limitsTitle}>
        <ul className="flex flex-col gap-1 list-disc pl-4">
          {de.limits.items.map((item) => <li key={item}>{item}</li>)}
        </ul>
        <p>{d.inbox.enabled ? de.limits.writesInbox : de.limits.readOnly}</p>
      </Section>
    </div>
  );
}
