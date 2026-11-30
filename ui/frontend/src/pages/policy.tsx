// Policy view: what /api/v1/policy says (read once by the server at its start). Start commands are masked by the server
// (a heuristic, the page says so); of env only the names exist. Every cut is a visible number.
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import { formatInt } from "@/lib/format";
import type { PolicyView } from "@/lib/types";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Kv, LabelChips, Note, PageIntro } from "@/components/bits";

const cut = (n: number | undefined, what: string) => (n && n > 0 ? <Note>{de.policyPage.cut(formatInt(n), what)}</Note> : null);
const P = de.policyPage;

type Known = Extract<PolicyView, { known: true }>;

function View({ p }: { p: Known }) {
  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{P.masking}</PageIntro>
      {p.size_truncated ? <Note>{P.size}</Note> : null}
      <Card>
        <CardContent>
          <dl className="flex flex-col gap-2 text-sm">
            <Kv k={P.kv.owner}>{p.owner || "–"}</Kv>
            <Kv k={P.kv.allow}>
              {p.egress_allow.length ? <span className="inline-flex flex-wrap gap-1">{p.egress_allow.map((x, i) => <code key={`${i}:${x}`} className="rounded-sm border px-1">{x}</code>)}</span> : P.allowEmpty}
            </Kv>
            <Kv k={P.kv.labels}><LabelChips labels={p.initial_labels} /></Kv>
            <Kv k={P.kv.limits}>{P.limits(formatInt(p.limits.max_calls), formatInt(p.limits.max_calls_per_tool), formatInt(p.limits.max_rejected), formatInt(p.limits.approval_timeout))}</Kv>
            <Kv k={P.kv.sha}>{p.source_sha256 ? <code>{p.source_sha256}</code> : "–"}</Kv>
          </dl>
        </CardContent>
      </Card>
      {p.egress_allow_truncated && p.egress_allow_truncated > 0 ? <Note>{P.allowCut(formatInt(p.egress_allow_truncated))}</Note> : null}

      <section aria-labelledby="ctl-h" className="flex flex-col gap-2">
        <h2 id="ctl-h" className="label-caps text-[15px] font-bold">{P.controls}</h2>
        <Card><CardContent>
          <Table label={P.controls}>
            <TableHeader><TableRow><TableHead>{P.controlCols.name}</TableHead><TableHead>{P.controlCols.value}</TableHead></TableRow></TableHeader>
            <TableBody>
              {Object.keys(p.controls).sort().map((k) => {
                const v = Object.getOwnPropertyDescriptor(p.controls, k)?.value as unknown;
                return (
                  <TableRow key={k}>
                    <TableCell><code>{k}</code></TableCell>
                    <TableCell>{v === true ? P.on : v === false ? <strong>{P.off}</strong> : String(v)}</TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </CardContent></Card>
      </section>

      <section aria-labelledby="srv-h" className="flex flex-col gap-3">
        <h2 id="srv-h" className="label-caps text-[15px] font-bold">{P.servers}</h2>
        {p.servers.map((s, i) => (
          <Card key={`${i}:${s.name}`} aria-label={`${P.servers} ${s.name}`}>
            <CardHeader><CardTitle className="normal-case tracking-normal"><span className="font-bold">{s.name}</span> <span className="font-normal text-muted-foreground">({s.trust === "internal" ? P.trustInternal : P.trustThird})</span></CardTitle></CardHeader>
            <CardContent className="flex flex-col gap-3">
              <dl className="flex flex-col gap-2 text-sm">
                <Kv k={P.srv.program}><code>{s.program || "–"}</code></Kv>
                <Kv k={P.srv.start}><code className="whitespace-pre-wrap">{s.start.join(" ")}</code></Kv>
                <Kv k={P.srv.env}>{s.env_names.length ? s.env_names.join(", ") : "–"}</Kv>
                <Kv k={P.srv.passthrough}>{s.env_passthrough.length ? s.env_passthrough.join(", ") : "–"}</Kv>
              </dl>
              {cut(s.start_truncated, P.startCut)}
              {s.tools.length ? (
                <Table label={`${P.toolCols.tool}: ${s.name}`}>
                  <TableHeader><TableRow><TableHead>{P.toolCols.tool}</TableHead><TableHead>{P.toolCols.effect}</TableHead><TableHead>{P.toolCols.labels}</TableHead><TableHead>{P.toolCols.recipients}</TableHead><TableHead>{P.toolCols.paths}</TableHead><TableHead>{P.toolCols.owner}</TableHead></TableRow></TableHeader>
                  <TableBody>
                    {s.tools.map((t, j) => (
                      <TableRow key={`${j}:${t.name}`}>
                        <TableCell><code>{t.name}</code></TableCell>
                        <TableCell>{t.effect || <span className="text-muted-foreground">{P.byDefault}</span>}</TableCell>
                        <TableCell><LabelChips labels={t.labels} none={P.byTrust} /></TableCell>
                        <TableCell>{t.recipient_args.join(", ") || "–"}</TableCell>
                        <TableCell>{(t.path_args ?? []).join(", ") || "–"}</TableCell>
                        <TableCell>{t.owner_reply_ok ? P.yes : P.no}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              ) : <p className="text-sm text-muted-foreground">{P.noTools}</p>}
              {cut(s.tools_truncated, P.toolsCut)}
            </CardContent>
          </Card>
        ))}
        {cut(p.servers_truncated, P.serversCut)}
      </section>

      <section aria-labelledby="prof-h" className="flex flex-col gap-2">
        <h2 id="prof-h" className="label-caps text-[15px] font-bold">{P.profiles}</h2>
        <Card><CardContent>
          <Table label={P.profiles}>
            <TableHeader><TableRow><TableHead>{P.profileCols.name}</TableHead><TableHead>{P.profileCols.allow}</TableHead></TableRow></TableHeader>
            <TableBody>
              {p.profiles.map((pr, i) => (
                <TableRow key={`${i}:${pr.name}`}>
                  <TableCell><code>{pr.name}</code></TableCell>
                  <TableCell>{pr.allow.join(", ") || "–"}{pr.allow_truncated && pr.allow_truncated > 0 ? P.allowCutProfile(formatInt(pr.allow_truncated)) : ""}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent></Card>
        {cut(p.profiles_truncated, P.profilesCut)}
      </section>
    </div>
  );
}

export function PolicyPage({ d }: { d: Dashboard }) {
  const p = usePolicy(d, true);
  if (p === null) return <p className="text-sm text-muted-foreground">{P.loading}</p>;
  if ("error" in p) return <Note>{P.error}</Note>;
  if (!p.known) return <Note>{P.unknown}</Note>;
  return <View p={p} />;
}
