import { CheckCircle2, HelpCircle, ShieldX } from "lucide-react";
import { de } from "@/i18n/de";
import { formatInt } from "@/lib/format";
import type { Stats } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/states";

function AllowBadge({ allowed }: { allowed: boolean | null }) {
  if (allowed === true) return <Badge variant="ok"><CheckCircle2 aria-hidden />{de.hosts.allowYes}</Badge>;
  if (allowed === false) return <Badge variant="bad"><ShieldX aria-hidden />{de.hosts.allowNo}</Badge>;
  return <Badge variant="muted"><HelpCircle aria-hidden />{de.hosts.allowUnknown}</Badge>;
}

export function HostsCard({ stats }: { stats: Stats | null }) {
  const hosts = stats?.hosts ?? [];
  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{de.hosts.title}</CardTitle>
        <CardDescription>{de.hosts.description}</CardDescription>
      </CardHeader>
      <CardContent>
        {hosts.length === 0 ? (
          <EmptyState>{de.hosts.empty}</EmptyState>
        ) : (
          <ul className="flex max-h-80 flex-col divide-y overflow-y-auto">
            {hosts.map((h, i) => (
              <li key={`${i}:${h.host}`} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 py-2">
                <code className="min-w-0 max-w-full flex-1 [overflow-wrap:anywhere]">{h.host === "" ? de.common.empty : h.host}</code>
                <span className="flex items-center gap-2">
                  <span className="text-xs tabular-nums text-muted-foreground">{de.hosts.count(formatInt(h.count))}</span>
                  <AllowBadge allowed={h.allowed} />
                </span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
