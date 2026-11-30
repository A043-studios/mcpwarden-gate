import { Flag } from "lucide-react";
import { de } from "@/i18n/de";
import { formatDateTime, shortSid } from "@/lib/format";
import { sessionHref, validSid } from "@/lib/safe-href";
import type { SessionRow } from "@/lib/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/states";
import { LabelStrip, StripLegend } from "@/components/label-strip";

/** The last sessions as small label strips with a flow-protection trigger mark. */
export function LabelHistory({ sessions }: { sessions: SessionRow[] }) {
  const rows = sessions.filter((s) => s.strip?.known !== false && (s.strip?.segments.length ?? 0) > 0).slice(0, 8);
  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{de.labels.title}</CardTitle>
        <CardDescription>{de.labels.description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {rows.length === 0 ? (
          <EmptyState>{de.labels.empty}</EmptyState>
        ) : (
          <>
            <ul className="flex flex-col gap-2.5">
              {rows.map((s) => {
                const triggered = typeof s.flow_trigger_seq === "number";
                return (
                  <li key={s.sid} className="grid grid-cols-[6.5rem_1fr_auto] items-center gap-3">
                    <span className="flex flex-col text-xs leading-tight">
                      {validSid(s.sid) ? <a href={sessionHref(s.sid)} className="rounded-sm font-medium underline-offset-2 hover:underline"><code>{shortSid(s.sid)}</code></a> : <code>{shortSid(s.sid)}</code>}
                      <span className="text-muted-foreground">{formatDateTime(s.start_ts)}</span>
                    </span>
                    <LabelStrip session={s} />
                    {triggered ? <span className="flex items-center gap-1 text-xs font-medium text-bad" title={de.labels.triggerMark}><Flag aria-hidden className="size-3.5" /><span className="sr-only">{de.labels.triggerMark}</span></span> : <span aria-hidden className="w-4" />}
                  </li>
                );
              })}
            </ul>
            <StripLegend />
          </>
        )}
      </CardContent>
    </Card>
  );
}
