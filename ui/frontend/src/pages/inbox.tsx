// The approvals inbox (only with --inbox): the open requests and the one thing this dashboard writes, a person's decision
// on one request. Rules this file keeps (docs/SPEC-inbox.md, 5):
//  * nothing is sent without a click: `send` is called only from the onClick of the buttons below; no effect, timer, stream
//    hint or key press sends anything, and there is no shortcut for "grant";
//  * "Ablehnen" is one click; "Freigeben" is two steps: a dialog with the readable form and the time left, whose focus
//    starts on "Ablehnen";
//  * the dialog stays bound to the request it was opened for (a snapshot with its id); when the list changes and the
//    request is gone, the dialog says so and sends nothing;
//  * every text is a React text node; no raw value becomes an attribute (ids are the checked 32 hex digits).
// The dialog is the native <dialog> (showModal): it needs no library, which would inject a <style> the CSP blocks.
import { useCallback, useEffect, useRef, useState } from "react";
import { de } from "@/i18n/de";
import { NetError } from "@/lib/api";
import type { Dashboard } from "@/hooks/use-dashboard";
import { FAILS, failEndsRequest, failText, leftText, secondsLeft } from "@/lib/inbox";
import type { InboxRequest } from "@/lib/types";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { LabelChips, Note, PageIntro } from "@/components/bits";
import { cn } from "@/lib/utils";

const I = de.inbox;

function useNow(active: boolean): number {
  const [now, setNow] = useState(() => performance.now());
  useEffect(() => {
    if (!active) return;
    setNow(performance.now());
    const id = setInterval(() => setNow(performance.now()), 1000);
    return () => clearInterval(id);
  }, [active]);
  return now;
}

function Destinations({ req }: { req: InboxRequest }) {
  // foreign and hidden destinations first, marked; then the others. How many there are and how many are not shown
  const foreign = new Set(req.foreign);
  const risky = (x: InboxRequest["dests"][number]) => foreign.has(x.host) || x.flags.length > 0;
  const rows = req.dests.slice().sort((a, b) => Number(risky(b)) - Number(risky(a)));
  if (rows.length === 0) return <p className="text-sm text-muted-foreground">{I.noDest}</p>;
  const total = Math.max(req.destTotal, rows.length);
  const rest = total - rows.length;
  return (
    <div className="flex flex-col gap-2">
      {total > 20 ? <p role="alert" className="rounded-md border border-bad/40 bg-bad-bg px-3 py-2 text-sm text-bad">{I.destWarn(total)}</p> : null}
      <ul className="flex flex-col gap-1 text-sm">
        {rows.map((x, i) => (
          <li key={`${i}:${x.host}:${x.raw}`} className="break-all [overflow-wrap:anywhere]">
            <code>{x.host || x.effective || x.raw}</code>
            {foreign.has(x.host) ? <strong className="ml-2 text-bad">{I.notAllowed}</strong> : null}
            {x.flags.length ? <strong className="ml-2 text-bad">{I.disguised(x.flags.join(", "))}</strong> : null}
            {x.raw && x.raw !== x.host ? <span className="ml-2 text-muted-foreground">{I.writtenAs(x.raw)}</span> : null}
          </li>
        ))}
      </ul>
      {rest > 0 ? <Note>{I.moreDests(rest)}</Note> : null}
    </div>
  );
}

function Details({ req }: { req: InboxRequest }) {
  return (
    <div className="flex flex-col gap-3 text-sm">
      <p><strong>{I.why}</strong>{req.reason} <code className="rounded-sm bg-muted px-1">{req.control}</code></p>
      <p><strong>{I.labelsBefore}</strong><LabelChips labels={req.labels} /></p>
      <h3 className="label-caps text-[14px] font-bold">{I.destinations}</h3>
      <Destinations req={req} />
      <h3 className="label-caps text-[14px] font-bold">{I.readable}</h3>
      <div className="whitespace-pre-wrap rounded-md border bg-muted px-3 py-2 [overflow-wrap:anywhere]">{req.message}</div>
      <h3 className="label-caps text-[14px] font-bold">{I.preview}</h3>
      {req.preview.length === 0 ? <p className="text-muted-foreground">{I.noArgs}</p> : (
        <Table label={I.previewLabel}>
          <TableHeader><TableRow><TableHead>{I.previewCols.arg}</TableHead><TableHead>{I.previewCols.value}</TableHead></TableRow></TableHeader>
          <TableBody>
            {req.preview.map(([k, v], i) => <TableRow key={`${i}:${k}`}><TableCell><code>{k}</code></TableCell><TableCell className="whitespace-pre-wrap">{v}</TableCell></TableRow>)}
          </TableBody>
        </Table>
      )}
      {req.more ? <p className="text-muted-foreground">{I.moreFields(req.more)}</p> : null}
    </div>
  );
}

function DecisionDialog({ req, present, busy, now, onSend, onClose }: {
  req: InboxRequest; present: boolean; busy: boolean; now: number; onSend(r: InboxRequest, d: "grant" | "deny"): void; onClose(): void;
}) {
  const dlg = useRef<HTMLDialogElement>(null);
  const deny = useRef<HTMLButtonElement>(null);
  const back = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    const el = dlg.current;
    if (!el) return;
    if (!el.open) el.showModal();
    (deny.current ?? back.current)?.focus(); // the default is to deny
    return () => { if (el.open) el.close(); };
  }, []);

  useEffect(() => { if (!present) back.current?.focus(); }, [present]); // the request vanished: the only button left is "close"

  const left = secondsLeft(req, now);
  return (
    <dialog
      ref={dlg}
      aria-labelledby="dlg-title"
      onClose={onClose}
      className="m-auto max-h-[90svh] w-[min(46rem,calc(100vw-2rem))] overflow-y-auto rounded-xl border bg-card p-5 text-card-foreground backdrop:bg-black/60"
    >
      {present ? (
        <div className="flex flex-col gap-3">
          <h3 id="dlg-title" className="text-lg font-bold [overflow-wrap:anywhere]">{I.dlgTitle(req.tool)}</h3>
          <p className="text-sm">{I.timeLeft}<strong role="timer">{leftText(left)}</strong>{I.afterExpiry}</p>
          <Details req={req} />
          <p className="flex flex-wrap gap-2">
            <button ref={deny} type="button" className={cn(buttonVariants({ variant: "outline" }), "w-full border-bad text-bad sm:w-auto")} disabled={busy} onClick={() => onSend(req, "deny")}>{I.deny}</button>
            <button type="button" className={cn(buttonVariants({ variant: "default" }), "w-full sm:w-auto")} disabled={busy || left <= 0} onClick={() => onSend(req, "grant")}>{I.dlgGrant}</button>
            <button ref={back} type="button" className={cn(buttonVariants({ variant: "ghost" }), "w-full sm:w-auto")} onClick={onClose}>{I.back}</button>
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          <h3 id="dlg-title" className="text-lg font-bold">{I.gone}</h3>
          <p className="text-sm">{I.goneBody}</p>
          <p><button ref={back} type="button" className={buttonVariants({ variant: "outline" })} onClick={onClose}>{I.close}</button></p>
        </div>
      )}
    </dialog>
  );
}

export function InboxPage({ d }: { d: Dashboard }) {
  const inbox = d.inbox;
  const [open, setOpen] = useState<InboxRequest | null>(null); // the request the dialog was opened for (a snapshot)
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState<{ text: string; bad: boolean } | null>(null);
  const now = useNow(inbox.requests.length > 0 || open !== null);

  const send = useCallback((req: InboxRequest, decision: "grant" | "deny") => {
    if (busy) return;
    setBusy(true);
    void d.transport.decide(req.id, decision)
      .then(() => {
        setStatus({ text: decision === "grant" ? I.sentGrant(req.tool) : I.sentDeny(req.tool), bad: false });
        setOpen(null);
      })
      .catch((e: unknown) => {
        const code = e instanceof NetError ? e.status : -1;
        setStatus({ text: failText(code), bad: true });
        if (failEndsRequest(code)) setOpen(null);
        d.fail(e);
      })
      .finally(() => { setBusy(false); d.reload(); });
  }, [busy, d]);

  const present = open !== null && inbox.requests.some((r) => r.id === open.id);

  if (!inbox.enabled) return <div className="flex flex-col gap-4"><PageIntro>{I.intro}</PageIntro><Note>{I.off}</Note></div>;

  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{I.intro}</PageIntro>
      <p role="status" aria-live="polite" className={cn("min-h-5 text-sm", status?.bad ? "rounded-md border border-warn/40 bg-warn-bg px-3 py-2 text-warn" : "text-muted-foreground")}>{status?.text ?? ""}</p>
      {inbox.error ? <p role="alert" className="rounded-md border border-warn/40 bg-warn-bg px-3 py-2 text-sm text-warn">{inbox.error === 401 ? FAILS[401] : I.loadError}</p> : null}
      {inbox.invalid ? <Note>{I.invalid(inbox.invalid)}</Note> : null}
      {inbox.requests.length === 0 ? <p className="text-sm text-muted-foreground">{I.empty}</p> : null}
      {inbox.requests.map((req) => (
        <Card key={req.id} aria-labelledby={`req-${req.id}`}>
          <CardHeader>
            <CardTitle id={`req-${req.id}`} className="flex flex-wrap items-center gap-2 normal-case tracking-normal">
              <code className="text-base">{req.tool}</code>
              <code className="rounded-sm bg-muted px-1 text-xs font-normal">{req.control}</code>
              <strong role="timer" className="text-sm font-semibold tabular-nums">{leftText(secondsLeft(req, now))}</strong>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <Details req={req} />
            <p className="flex flex-wrap gap-2">
              <Button variant="outline" className="w-full border-bad text-bad sm:w-auto" disabled={busy} onClick={() => send(req, "deny")}>{I.deny}</Button>
              <Button variant="outline" className="w-full sm:w-auto" disabled={busy} onClick={() => setOpen(req)}>{I.grant}</Button>
            </p>
          </CardContent>
        </Card>
      ))}
      {open ? <DecisionDialog key={open.id} req={open} present={present} busy={busy} now={now} onSend={send} onClose={() => setOpen(null)} /> : null}
    </div>
  );
}
