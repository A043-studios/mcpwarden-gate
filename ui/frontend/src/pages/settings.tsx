// Settings page (only with --manage): remove servers, manage egress entries.
// Rules this file keeps (docs/SPEC-manage.md):
//  * nothing is applied without a click in the confirmation dialog;
//  * display_sha256 is computed locally from the proposal data, not taken from the server's field;
//  * confirm="terminal" shows the command only — no Apply button;
//  * every text is a React text node; no raw value becomes an attribute.
import { useCallback, useEffect, useRef, useState } from "react";
import { de } from "@/i18n/de";
import { NetError } from "@/lib/api";
import type { Dashboard } from "@/hooks/use-dashboard";
import {
  applyProposal, computeDisplaySha256, discardProposal, getManageState, postProposal, postUndo,
  type ManageState, type Proposal,
} from "@/lib/manage";
import type { PolicyView } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Note, PageIntro } from "@/components/bits";
import { CardSkeleton } from "@/components/states";

const S = de.settingsPage;

function manageErrorText(e: unknown): string {
  if (e instanceof NetError) {
    const body = (e as { body?: unknown }).body;
    if (body && typeof body === "object") {
      const reason = (body as { reason?: unknown }).reason;
      if (typeof reason === "string" && reason) return reason;
    }
    return de.states.errorHttp(e.status);
  }
  return S.sendError;
}

function ChangeRow({ c }: { c: Proposal["changes"][number] }) {
  const kind = S.changeKinds[c.kind] ?? c.kind;
  const oldVal = c.old !== null && c.old !== undefined ? String(c.old) : "–";
  const newVal = c.new !== null && c.new !== undefined ? String(c.new) : "–";
  return (
    <TableRow>
      <TableCell>{kind}</TableCell>
      <TableCell><code className="text-xs">{c.path}</code></TableCell>
      <TableCell className="tabular-nums text-xs">{oldVal}</TableCell>
      <TableCell className="tabular-nums text-xs">{newVal}</TableCell>
    </TableRow>
  );
}

function ConfirmDialog({
  proposal, sending, onApply, onDiscard, onClose, sendError,
}: {
  proposal: Proposal;
  sending: boolean;
  onApply(): void;
  onDiscard(): void;
  onClose(): void;
  sendError: string | null;
}) {
  const isTerminal = proposal.confirm === "terminal";
  const D = S.dialog;
  return (
    <div className="flex flex-col gap-4">
      <h2 className="label-caps text-[15px] font-bold">{D.title}</h2>

      {proposal.widening ? (
        <p role="alert" className="rounded-md border border-bad/40 bg-bad-bg px-3 py-2 text-sm text-bad">{D.widening}</p>
      ) : null}

      <section aria-labelledby="dlg-changes-h" className="flex flex-col gap-2">
        <h3 id="dlg-changes-h" className="text-sm font-semibold">{D.changes}</h3>
        <Table label={D.changes}>
          <TableHeader>
            <TableRow>
              <TableHead>Art</TableHead>
              <TableHead>Pfad</TableHead>
              <TableHead>Vorher</TableHead>
              <TableHead>Nachher</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {proposal.changes.map((c, i) => <ChangeRow key={`${i}:${c.kind}:${c.path}`} c={c} />)}
          </TableBody>
        </Table>
      </section>

      {isTerminal ? (
        <div className="rounded-md border bg-muted px-3 py-2 text-sm">
          <p>{D.confirmTerminal}</p>
          {proposal.command ? <p className="mt-1"><code className="break-all text-xs">{D.confirmTerminalCmd(proposal.command)}</code></p> : null}
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">{D.confirmClick}</p>
      )}

      {sendError ? <p role="alert" className="text-sm text-bad">{sendError}</p> : null}

      <div className="flex gap-2">
        {isTerminal ? (
          <Button variant="outline" onClick={onClose} disabled={sending}>{D.close}</Button>
        ) : (
          <>
            <Button onClick={onApply} disabled={sending}>{D.apply}</Button>
            <Button variant="outline" onClick={onDiscard} disabled={sending}>{D.discard}</Button>
          </>
        )}
        {!isTerminal ? (
          <Button variant="ghost" className="ml-auto" onClick={onDiscard} disabled={sending}>{D.discard}</Button>
        ) : null}
      </div>
    </div>
  );
}

export function SettingsPage({ d }: { d: Dashboard }) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [manageState, setManageState] = useState<ManageState | null>(null);
  const [policy, setPolicy] = useState<PolicyView | null>(null);
  const [proposal, setProposal] = useState<Proposal | null>(null);
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<string | null>(null);
  const [newEgress, setNewEgress] = useState("");
  const [newToolByProfile, setNewToolByProfile] = useState<Record<string, string>>({});
  const [reloadNonce, setReloadNonce] = useState(0);
  const dialogRef = useRef<HTMLDialogElement>(null);

  // Load manage state and policy in parallel
  useEffect(() => {
    let alive = true;
    setLoading(true);
    setError(null);
    void (async () => {
      try {
        const [ms, pv] = await Promise.all([getManageState(), d.transport.policy()]);
        if (!alive) return;
        setManageState(ms);
        setPolicy(pv);
      } catch (e) {
        if (!alive) return;
        setError(e instanceof NetError ? de.states.errorHttp(e.status) : S.loadError);
      } finally {
        if (alive) setLoading(false);
      }
    })();
    return () => { alive = false; };
  }, [d.transport, reloadNonce]);

  // Show / close the native dialog when proposal changes
  useEffect(() => {
    const dlg = dialogRef.current;
    if (!dlg) return;
    if (proposal) dlg.showModal();
    else if (dlg.open) dlg.close();
  }, [proposal]);

  const submit = useCallback(async (ops: readonly unknown[]) => {
    if (!manageState || sending) return;
    setSending(true);
    setSendError(null);
    try {
      const p = await postProposal(manageState.policy_sha256, ops);
      setProposal(p);
    } catch (e) {
      setSendError(manageErrorText(e));
    } finally {
      setSending(false);
    }
  }, [manageState, sending]);

  const handleApply = useCallback(() => {
    if (!proposal || sending) return;
    setSending(true);
    setSendError(null);
    void (async () => {
      try {
        const hash = await computeDisplaySha256(proposal);
        await applyProposal(proposal.id, hash);
        setProposal(null);
        setReloadNonce((n) => n + 1);
        d.reload();
      } catch (e) {
        setSendError(manageErrorText(e));
      } finally {
        setSending(false);
      }
    })();
  }, [proposal, sending, d]);

  const handleDiscard = useCallback(() => {
    if (!proposal) return;
    const id = proposal.id;
    setProposal(null);
    void discardProposal(id).catch(() => undefined);
  }, [proposal]);

  const handleClose = useCallback(() => {
    setProposal(null);
  }, []);

  const handleUndo = useCallback(() => {
    if (!manageState || sending) return;
    setSending(true);
    setSendError(null);
    void (async () => {
      try {
        const p = await postUndo();
        setProposal(p);
      } catch (e) {
        setSendError(manageErrorText(e));
      } finally {
        setSending(false);
      }
    })();
  }, [manageState, sending]);

  const knownPolicy = policy && policy.known ? policy : null;

  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{S.intro}</PageIntro>

      {loading ? <CardSkeleton lines={4} /> : null}
      {!loading && error ? (
        <div className="rounded-xl border border-bad/40 bg-bad-bg px-4 py-3 text-sm text-bad">
          <p>{error}</p>
          <button className="mt-1 underline" onClick={() => setReloadNonce((n) => n + 1)}>{de.states.retry}</button>
        </div>
      ) : null}

      {!loading && policy && !policy.known ? (
        <p className="text-sm text-muted-foreground">{S.noPolicy}</p>
      ) : null}

      {!loading && knownPolicy ? (
        <>
          {/* Servers */}
          <section aria-labelledby="srv-h" className="flex flex-col gap-2">
            <h2 id="srv-h" className="label-caps text-[15px] font-bold">{S.servers.title}</h2>
            <Card>
              <CardContent>
                {knownPolicy.servers.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{S.servers.empty}</p>
                ) : (
                  <Table label={S.servers.title}>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Name</TableHead>
                        <TableHead>Trust</TableHead>
                        <TableHead />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {knownPolicy.servers.map((srv) => (
                        <TableRow key={srv.name}>
                          <TableCell><code>{srv.name}</code></TableCell>
                          <TableCell className="text-muted-foreground">{srv.trust}</TableCell>
                          <TableCell className="text-right">
                            <Button
                              variant="outline" size="sm"
                              disabled={sending || !manageState}
                              onClick={() => { void submit([{ op: "remove_server", server: srv.name }]); }}
                            >
                              {S.servers.remove}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
                {knownPolicy.servers_truncated && knownPolicy.servers_truncated > 0 ? (
                  <Note>{de.states.truncated(knownPolicy.servers_truncated, "Server")}</Note>
                ) : null}
              </CardContent>
            </Card>
          </section>

          {/* Egress allowlist */}
          <section aria-labelledby="egress-h" className="flex flex-col gap-2">
            <h2 id="egress-h" className="label-caps text-[15px] font-bold">{S.egress.title}</h2>
            <Card>
              <CardContent className="flex flex-col gap-3">
                {knownPolicy.egress_allow.length === 0 ? (
                  <p className="text-sm text-muted-foreground">{S.egress.empty}</p>
                ) : (
                  <Table label={S.egress.title}>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Domain</TableHead>
                        <TableHead />
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {knownPolicy.egress_allow.map((x, i) => (
                        <TableRow key={`${i}:${x}`}>
                          <TableCell><code>{x}</code></TableCell>
                          <TableCell className="text-right">
                            <Button
                              variant="outline" size="sm"
                              disabled={sending || !manageState}
                              onClick={() => { void submit([{ op: "remove_egress", domain: x }]); }}
                            >
                              {S.egress.remove}
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
                {knownPolicy.egress_allow_truncated && knownPolicy.egress_allow_truncated > 0 ? (
                  <Note>{de.policyPage.allowCut(String(knownPolicy.egress_allow_truncated))}</Note>
                ) : null}

                {/* Add egress */}
                <div className="flex gap-2 pt-1">
                  <input
                    type="text"
                    value={newEgress}
                    onChange={(e) => setNewEgress(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && newEgress.trim() && !sending && manageState) {
                        void submit([{ op: "add_egress", domain: newEgress.trim() }]);
                        setNewEgress("");
                      }
                    }}
                    placeholder={S.egress.placeholder}
                    aria-label={S.egress.addLabel}
                    disabled={sending || !manageState}
                    className="min-w-0 flex-1 rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-50"
                  />
                  <Button
                    variant="outline" size="sm"
                    disabled={sending || !manageState || !newEgress.trim()}
                    onClick={() => { void submit([{ op: "add_egress", domain: newEgress.trim() }]); setNewEgress(""); }}
                  >
                    {S.egress.addBtn}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </section>

          {/* Profiles */}
          <section aria-labelledby="profiles-h" className="flex flex-col gap-2">
            <h2 id="profiles-h" className="label-caps text-[15px] font-bold">{S.profiles.title}</h2>
            {knownPolicy.profiles.length === 0 ? (
              <Card><CardContent><p className="text-sm text-muted-foreground">{S.profiles.empty}</p></CardContent></Card>
            ) : (
              knownPolicy.profiles.map((prof) => {
                const val = newToolByProfile[prof.name] ?? "";
                return (
                  <Card key={prof.name}>
                    <CardContent className="flex flex-col gap-3">
                      <h3 className="text-sm font-semibold"><code>{prof.name}</code></h3>
                      {prof.allow.length === 0 ? (
                        <p className="text-sm text-muted-foreground">{S.profiles.emptyAllow}</p>
                      ) : (
                        <Table label={`${S.profiles.title}: ${prof.name}`}>
                          <TableBody>
                            {prof.allow.map((t, i) => (
                              <TableRow key={`${i}:${t}`}>
                                <TableCell><code className="text-xs">{t}</code></TableCell>
                                <TableCell className="text-right">
                                  <Button
                                    variant="outline" size="sm"
                                    disabled={sending || !manageState}
                                    onClick={() => { void submit([{ op: "disallow_tool", profile: prof.name, tool: t }]); }}
                                  >{S.profiles.remove}</Button>
                                </TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      )}
                      {prof.allow_truncated && prof.allow_truncated > 0 ? (
                        <Note>{de.states.truncated(prof.allow_truncated, "Tools")}</Note>
                      ) : null}
                      <div className="flex gap-2 pt-1">
                        <input
                          type="text"
                          value={val}
                          onChange={(e) => setNewToolByProfile((m) => ({ ...m, [prof.name]: e.target.value }))}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" && val.trim() && !sending && manageState) {
                              void submit([{ op: "allow_tool", profile: prof.name, tool: val.trim() }]);
                              setNewToolByProfile((m) => ({ ...m, [prof.name]: "" }));
                            }
                          }}
                          placeholder={S.profiles.placeholder}
                          aria-label={`${S.profiles.addLabel}: ${prof.name}`}
                          disabled={sending || !manageState}
                          className="min-w-0 flex-1 rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-50"
                        />
                        <Button
                          variant="outline" size="sm"
                          disabled={sending || !manageState || !val.trim()}
                          onClick={() => {
                            void submit([{ op: "allow_tool", profile: prof.name, tool: val.trim() }]);
                            setNewToolByProfile((m) => ({ ...m, [prof.name]: "" }));
                          }}
                        >{S.profiles.addBtn}</Button>
                      </div>
                    </CardContent>
                  </Card>
                );
              })
            )}
            {knownPolicy.profiles_truncated && knownPolicy.profiles_truncated > 0 ? (
              <Note>{de.states.truncated(knownPolicy.profiles_truncated, "Profile")}</Note>
            ) : null}
          </section>
        </>
      ) : null}

      {/* Undo */}
      {!loading && manageState ? (
        <div className="flex justify-end">
          <Button variant="ghost" size="sm" disabled={sending} onClick={handleUndo}>{S.undo}</Button>
        </div>
      ) : null}

      {/* Send error (outside dialog, for proposal submission errors) */}
      {sendError && !proposal ? (
        <p role="alert" className="text-sm text-bad">{sendError}</p>
      ) : null}

      {/* Confirmation dialog */}
      <dialog
        ref={dialogRef}
        className="w-full max-w-2xl rounded-xl border bg-card p-6 shadow-xl backdrop:bg-black/50"
        onClose={handleClose}
      >
        {proposal ? (
          <ConfirmDialog
            proposal={proposal}
            sending={sending}
            onApply={handleApply}
            onDiscard={handleDiscard}
            onClose={handleClose}
            sendError={proposal ? sendError : null}
          />
        ) : null}
      </dialog>
    </div>
  );
}
