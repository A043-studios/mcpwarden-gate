// The table pages of the model: Blockierungen, Ziele (Egress), Freigaben, Quarantäne. Counts come from the model, which
// is built from every row of the log; every cut is a visible number.
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import { formatInt } from "@/lib/format";
import { own } from "@/lib/own";
import { validSid } from "@/lib/safe-href";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { CardSkeleton } from "@/components/states";
import { Fragment } from "react";
import { Dash, Note, PageIntro, SeqLink, SessionLink, ToolName, kindText } from "@/components/bits";
import { CheckCircle2, HelpCircle, ShieldX } from "lucide-react";

function truncNote(trunc: Record<string, number>, key: string) {
  const n = trunc[key];
  const what = own(de.texts.trunc, key) ?? key;
  return n ? <Note>{de.texts.notShown(formatInt(n), what)}</Note> : null;
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="grid min-h-24 place-items-center rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">{children}</p>;
}

export function BlocksPage({ d }: { d: Dashboard }) {
  const m = d.model;
  if (!m) return <CardSkeleton lines={4} />;
  const c = de.blocksPage.cols;
  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{de.blocksPage.intro}</PageIntro>
      {m.blocks.length === 0 ? <Empty>Noch keine Blockierungen — alle Tool-Calls wurden erlaubt.</Empty> : (
        <Card><CardContent>
          <Table label={de.blocksPage.tableLabel}>
            <TableHeader><TableRow><TableHead>{c.control}</TableHead><TableHead className="text-right">{c.count}</TableHead><TableHead>{c.tools}</TableHead><TableHead>{c.reasons}</TableHead></TableRow></TableHeader>
            <TableBody>
              {m.blocks.map((b, i) => (
                <TableRow key={`${i}:${b.control}`} className="align-top">
                  <TableCell className="min-w-[14ch]"><span className="rounded-sm bg-muted px-1">{b.control ? <ToolName name={b.control} /> : de.texts.unnamedControl}</span></TableCell>
                  <TableCell className="text-right">{formatInt(b.count)}</TableCell>
                  <TableCell className="min-w-[14ch]">{b.tools.length === 0 ? "–" : b.tools.map((t, i) => <Fragment key={`${i}:${t}`}>{i > 0 ? ", " : null}<ToolName name={t} /></Fragment>)}{b.tools_truncated ? de.blocksPage.moreTools(b.tools_truncated) : ""}</TableCell>
                  <TableCell>
                    <ul className="flex flex-col gap-1">
                      {b.reasons.map((r, j) => <li key={`${j}:${r.text}`}>{r.text || de.common.noReason} <span className="text-muted-foreground">({formatInt(r.count)}×)</span></li>)}
                      {b.reasons_truncated ? <li className="text-muted-foreground">{de.blocksPage.moreReasons(b.reasons_truncated)}</li> : null}
                    </ul>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent></Card>
      )}
      {truncNote(m.summary.truncated, "blocks")}
    </div>
  );
}

export function EgressPage({ d }: { d: Dashboard }) {
  const m = d.model;
  const policy = usePolicy(d, !!m);
  if (!m) return <CardSkeleton lines={4} />;
  const c = de.egressPage.cols;
  const cutAllow = policy && "known" in policy && policy.known ? (policy.egress_allow_truncated ?? 0) : 0;
  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{de.egressPage.intro}</PageIntro>
      {m.egress.length === 0 ? <Empty>Noch keine ausgehenden Verbindungen aufgezeichnet.</Empty> : (
        <Card><CardContent>
          <Table label={de.egressPage.tableLabel}>
            <TableHeader><TableRow><TableHead>{c.host}</TableHead><TableHead className="text-right">{c.count}</TableHead><TableHead className="text-right">{c.sent}</TableHead><TableHead>{c.allow}</TableHead><TableHead>{c.first}</TableHead></TableRow></TableHeader>
            <TableBody>
              {m.egress.map((e, i) => (
                <TableRow key={`${i}:${e.host}`} className={e.allowed === false ? "bg-bad-bg/40" : undefined}>
                  <TableCell><code>{e.host}</code></TableCell>
                  <TableCell className="text-right">{formatInt(e.count)}</TableCell>
                  <TableCell className="text-right">{formatInt(e.sent)}</TableCell>
                  <TableCell>
                    {e.allowed === true ? <span className="inline-flex items-center gap-1 text-ok"><CheckCircle2 aria-hidden className="size-3.5" />{de.egressPage.yes}</span>
                      : e.allowed === false ? <strong className="inline-flex items-center gap-1 text-bad"><ShieldX aria-hidden className="size-3.5" />{de.egressPage.no}</strong>
                      : <span className="inline-flex items-center gap-1 text-muted-foreground"><HelpCircle aria-hidden className="size-3.5" />{de.egressPage.unknown}</span>}
                  </TableCell>
                  <TableCell>
                    {e.first && validSid(e.first.sid) ? <span className="inline-flex items-center gap-1"><SessionLink sid={e.first.sid} /> seq <SeqLink sid={e.first.sid} seq={e.first.seq} /></span> : <Dash />}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent></Card>
      )}
      {truncNote(m.summary.truncated, "egress")}
      {cutAllow > 0 ? <Note>{de.egressPage.allowCut(formatInt(cutAllow))}</Note> : null}
    </div>
  );
}

export function ApprovalsPage({ d }: { d: Dashboard }) {
  const m = d.model;
  if (!m) return <CardSkeleton lines={4} />;
  const c = de.approvalsPage.cols;
  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{de.approvalsPage.intro}</PageIntro>
      {m.approvals.length === 0 ? <Empty>Keine offenen Freigabe-Anfragen.</Empty> : (
        <Card><CardContent>
          <Table label={de.approvalsPage.tableLabel}>
            <TableHeader><TableRow><TableHead>{c.control}</TableHead><TableHead className="text-right">{c.asked}</TableHead><TableHead className="text-right">{c.granted}</TableHead><TableHead className="text-right">{c.stamped}</TableHead><TableHead className="text-right">{c.rate}</TableHead><TableHead>{c.notes}</TableHead></TableRow></TableHeader>
            <TableBody>
              {m.approvals.map((a, i) => (
                <TableRow key={`${i}:${a.control}`} className="align-top">
                  <TableCell><code className="rounded-sm bg-muted px-1">{a.control || de.texts.unnamedControl}</code></TableCell>
                  <TableCell className="text-right">{formatInt(a.asked)}</TableCell>
                  <TableCell className="text-right">{formatInt(a.granted)}</TableCell>
                  <TableCell className="text-right">{formatInt(a.stamped)}</TableCell>
                  <TableCell className="text-right">{typeof a.rate_percent === "number" ? `${a.rate_percent} %` : "–"}</TableCell>
                  <TableCell>
                    <span className="flex flex-col gap-1">
                      {a.fatigue ? <strong className="text-warn">{de.approvalsPage.fatigue}</strong> : null}
                      {a.unreviewed ? <strong className="text-warn">{de.approvalsPage.unreviewed}</strong> : null}
                      {!a.fatigue && !a.unreviewed ? <Dash /> : null}
                    </span>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent></Card>
      )}
      {truncNote(m.summary.truncated, "approvals")}
    </div>
  );
}

export function QuarantinePage({ d }: { d: Dashboard }) {
  const m = d.model;
  if (!m) return <CardSkeleton lines={4} />;
  const c = de.quarantinePage.cols;
  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{de.quarantinePage.intro}</PageIntro>
      {m.quarantine.length === 0 ? <Empty>{de.quarantinePage.empty}</Empty> : (
        <Card><CardContent>
          <Table label={de.quarantinePage.tableLabel}>
            <TableHeader><TableRow><TableHead>{c.session}</TableHead><TableHead>{c.seq}</TableHead><TableHead>{c.kind}</TableHead><TableHead>{c.target}</TableHead><TableHead>{c.reason}</TableHead></TableRow></TableHeader>
            <TableBody>
              {m.quarantine.map((q, i) => (
                <TableRow key={i}>
                  <TableCell>{typeof q.sid === "string" ? <SessionLink sid={q.sid} /> : <Dash />}</TableCell>
                  <TableCell>{typeof q.sid === "string" ? <SeqLink sid={q.sid} seq={q.seq} /> : <Dash />}</TableCell>
                  <TableCell>{(typeof q.kind === "string" ? kindText(q.kind) ?? q.kind : "") || "–"}</TableCell>
                  <TableCell>{(typeof q.server === "string" && q.server) || (typeof q.tool === "string" && q.tool) || "–"}</TableCell>
                  <TableCell>{(typeof q.reason === "string" && q.reason) || "–"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent></Card>
      )}
      {truncNote(m.summary.truncated, "quarantine")}
    </div>
  );
}
