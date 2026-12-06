// "Über das Projekt": fixed texts (de.ts) plus the version that /api/v1/health reports (shown as text, cut short).
import { useEffect, useState } from "react";
import { ExternalLink } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { A043_NAME, A043_URL } from "@/lib/brand";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Kv } from "@/components/bits";

const A = de.aboutPage;

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <Card aria-labelledby={id}>
      <CardHeader><CardTitle id={id}>{title}</CardTitle></CardHeader>
      <CardContent className="flex flex-col gap-2 text-sm">{children}</CardContent>
    </Card>
  );
}

export function AboutPage({ d }: { d: Dashboard }) {
  const [version, setVersion] = useState<string | null | undefined>(undefined); // undefined: asking; null: not known
  useEffect(() => {
    let live = true;
    d.transport.health().then(
      (h) => { if (live) setVersion(typeof h?.version === "string" && h.version !== "" ? h.version.slice(0, 40) : null); },
      () => { if (live) setVersion(null); },
    );
    return () => { live = false; };
  }, [d.transport]);

  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <Section id="about-what" title={A.whatTitle}><p>{A.what}</p></Section>
      <Section id="about-version" title={A.versionTitle}>
        <dl><Kv k={A.versionLabel}>{version === undefined ? "…" : version ?? A.versionUnknown}</Kv></dl>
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
        <ul className="list-disc space-y-1 pl-5">
          {de.limits.items.map((t) => <li key={t}>{t}</li>)}
          <li>{d.inbox.enabled ? de.limits.writesInbox : de.limits.readOnly}</li>
        </ul>
      </Section>
    </div>
  );
}
