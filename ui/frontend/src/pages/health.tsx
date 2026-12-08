// Server health tab: checks reachability of every configured MCP server via GET /api/v1/health/servers.
// Auto-refreshes every 30 seconds. Manual "Aktualisieren" button resets the timer.
import { useCallback, useEffect, useRef, useState } from "react";
import { RefreshCw } from "lucide-react";
import { de } from "@/i18n/de";
import { getJson, NetError } from "@/lib/api";
import { checkManageEnabled } from "@/lib/manage";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { PageIntro } from "@/components/bits";
import { CardSkeleton } from "@/components/states";
import { ServerAddWizard } from "@/pages/server-add";

const H = de.healthPage;
const AUTO_REFRESH_MS = 30_000;

interface ServerStatus {
  name: string;
  transport: string;
  reachable: boolean;
  detail: string;
}

interface HealthResult {
  servers: ServerStatus[];
}

function isHealthResult(v: unknown): v is HealthResult {
  if (!v || typeof v !== "object") return false;
  const r = v as Record<string, unknown>;
  if (!Array.isArray(r.servers)) return false;
  return r.servers.every(
    (s) =>
      s !== null &&
      typeof s === "object" &&
      typeof (s as Record<string, unknown>).name === "string" &&
      typeof (s as Record<string, unknown>).transport === "string" &&
      typeof (s as Record<string, unknown>).reachable === "boolean" &&
      typeof (s as Record<string, unknown>).detail === "string",
  );
}

function StatusBadge({ loading, reachable }: { loading: boolean; reachable?: boolean }) {
  if (loading) {
    return (
      <span className="inline-flex items-center gap-1 text-sm text-muted-foreground">
        <RefreshCw aria-hidden className="size-3 animate-spin" />
        {H.loading}
      </span>
    );
  }
  if (reachable) {
    return (
      <span className="inline-flex items-center gap-1 text-sm text-ok font-medium">
        <span aria-hidden className="size-2 rounded-full bg-ok" />
        {H.reachable}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-sm text-bad font-medium">
      <span aria-hidden className="size-2 rounded-full bg-bad" />
      {H.unreachable}
    </span>
  );
}

export function HealthPage() {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<HealthResult | null>(null);
  const [checkedAt, setCheckedAt] = useState<Date | null>(null);
  const [nonce, setNonce] = useState(0);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const [manageEnabled, setManageEnabled] = useState(false);
  const [addOpen, setAddOpen] = useState(false);

  useEffect(() => {
    void checkManageEnabled().then(setManageEnabled);
  }, []);

  const refresh = useCallback(() => {
    setNonce((n) => n + 1);
  }, []);

  // Auto-refresh timer: reset whenever nonce changes (i.e. manual refresh resets it too)
  useEffect(() => {
    if (timerRef.current !== null) clearInterval(timerRef.current);
    timerRef.current = setInterval(() => {
      setNonce((n) => n + 1);
    }, AUTO_REFRESH_MS);
    return () => {
      if (timerRef.current !== null) clearInterval(timerRef.current);
    };
  }, [nonce]);

  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    void (async () => {
      try {
        const data = await getJson("/api/v1/health/servers");
        if (!alive) return;
        if (!isHealthResult(data)) {
          setError(de.states.errorBad);
          return;
        }
        setResult(data);
        setCheckedAt(new Date());
      } catch (e) {
        if (!alive) return;
        setError(e instanceof NetError ? de.states.errorHttp(e.status) : de.states.errorNet);
      } finally {
        if (alive) setLoading(false);
      }
    })();
    return () => {
      alive = false;
    };
  }, [nonce]);

  const servers = result?.servers ?? [];

  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{H.title}</PageIntro>

      <div className="flex items-center justify-between gap-2">
        {checkedAt ? (
          <p className="text-xs text-muted-foreground">
            {H.lastChecked}{" "}
            <time dateTime={checkedAt.toISOString()}>
              {checkedAt.toLocaleTimeString()}
            </time>
          </p>
        ) : (
          <span />
        )}
        <div className="flex items-center gap-2">
          {manageEnabled && (
            <Button variant="outline" size="sm" onClick={() => setAddOpen(true)}>
              + {de.serverAdd.title}
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={refresh} disabled={loading}>
            <RefreshCw aria-hidden className={loading ? "mr-1.5 size-3.5 animate-spin" : "mr-1.5 size-3.5"} />
            {H.refresh}
          </Button>
        </div>
      </div>
      {addOpen && <ServerAddWizard onClose={() => setAddOpen(false)} />}

      {loading && !result ? <CardSkeleton lines={3} /> : null}

      {!loading && error ? (
        <div className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">
          <p>{error}</p>
          <button className="mt-1 underline" onClick={refresh}>
            {de.states.retry}
          </button>
        </div>
      ) : null}

      {result ? (
        <Card>
          <CardContent>
            {servers.length === 0 ? (
              <p className="text-sm text-muted-foreground">{H.noServers}</p>
            ) : (
              <Table label={H.title}>
                <TableHeader>
                  <TableRow>
                    <TableHead>{H.colServer}</TableHead>
                    <TableHead>{H.colTransport}</TableHead>
                    <TableHead>{H.colStatus}</TableHead>
                    <TableHead>{H.colDetail}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {servers.map((srv) => (
                    <TableRow key={srv.name}>
                      <TableCell>
                        <code className="font-mono text-xs">{srv.name}</code>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {srv.transport}
                      </TableCell>
                      <TableCell>
                        <StatusBadge loading={false} reachable={srv.reachable} />
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground">
                        {srv.detail}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
