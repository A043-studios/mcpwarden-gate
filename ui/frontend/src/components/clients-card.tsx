import { de } from "@/i18n/de";
import { formatInt } from "@/lib/format";
import type { Stats } from "@/lib/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/states";

export function ClientsCard({ stats }: { stats: Stats | null }) {
  const rows = stats?.by_client ?? [];

  return (
    <Card className="h-full">
      <CardHeader>
        <CardTitle>{de.clients.title}</CardTitle>
        <CardDescription>{de.clients.description}</CardDescription>
      </CardHeader>
      <CardContent>
        {rows.length === 0 ? (
          <EmptyState>{de.clients.empty}</EmptyState>
        ) : (
          <table className="w-full text-sm">
            <caption className="sr-only">{de.clients.tableCaption}</caption>
            <thead>
              <tr className="border-b text-left text-muted-foreground">
                <th scope="col" className="pb-1 pr-3 font-medium">{de.clients.colClient}</th>
                <th scope="col" className="pb-1 pr-3 text-right font-medium">{de.clients.colCalls}</th>
                <th scope="col" className="pb-1 pr-3 text-right font-medium">{de.clients.colBlocked}</th>
                <th scope="col" className="pb-1 text-right font-medium">{de.clients.colQuota}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.client} className="border-b border-border/40 last:border-0">
                  <td className="py-1 pr-3">
                    <code className="block max-w-[14rem] truncate" title={r.client}>
                      {r.client === "" ? de.common.empty : r.client}
                    </code>
                  </td>
                  <td className="py-1 pr-3 text-right tabular-nums">{formatInt(r.calls)}</td>
                  <td className="py-1 pr-3 text-right tabular-nums">
                    {r.blocked > 0 ? (
                      <span className="text-destructive">{formatInt(r.blocked)}</span>
                    ) : (
                      <span className="text-muted-foreground">–</span>
                    )}
                  </td>
                  <td className="py-1 text-right tabular-nums">
                    {r.quota_exceeded > 0 ? (
                      <span className="text-warning">{formatInt(r.quota_exceeded)}</span>
                    ) : (
                      <span className="text-muted-foreground">–</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </CardContent>
    </Card>
  );
}
