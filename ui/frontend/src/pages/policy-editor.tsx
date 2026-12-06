// Visual, form-based editor for the gateway policy.
// Loads current policy from GET /api/v1/policy; applies changes via the existing transport methods
// (updateGateway, updateControls, addProfile, updateProfile, deleteProfile).
import { useCallback, useEffect, useState } from "react";
import { Plus, X } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import type { PolicyView } from "@/lib/types";
import { cn } from "@/lib/utils";
import { Note, PageIntro } from "@/components/bits";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { useToast } from "@/components/toast";

const P = de.policyEditorPage;

type ApprovalVal = "elicit" | "deny" | "stamp";

type Known = Extract<PolicyView, { known: true }>;

// ── control metadata ──────────────────────────────────────────────────────────

const BOOL_CONTROLS: { key: string; label: string; desc: string }[] = [
  { key: "pinning", label: "Pinning", desc: P.controls.pinning },
  { key: "least_privilege", label: "Least privilege", desc: P.controls.least_privilege },
  { key: "egress", label: "Egress", desc: P.controls.egress },
  { key: "sanitise", label: "Sanitise", desc: P.controls.sanitise },
  { key: "flow", label: "Flow", desc: P.controls.flow },
  { key: "outbound_filter", label: "Outbound filter", desc: P.controls.outbound_filter },
  { key: "circuit_breaker", label: "Circuit breaker", desc: P.controls.circuit_breaker },
];

// ── helpers ───────────────────────────────────────────────────────────────────

function boolOf(v: unknown): boolean {
  return v === true;
}
function approvalOf(v: unknown): ApprovalVal {
  return v === "stamp" ? "stamp" : v === "deny" ? "deny" : "elicit";
}
function numOf(v: unknown, fallback: number): number {
  return typeof v === "number" && isFinite(v) ? v : fallback;
}

// ── Toggle switch ─────────────────────────────────────────────────────────────

function Toggle({ checked, onChange, disabled }: { checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border-2 border-transparent transition-colors",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        "disabled:cursor-not-allowed disabled:opacity-50",
        checked ? "bg-primary" : "bg-input",
      )}
    >
      <span
        className={cn(
          "pointer-events-none inline-block size-4 rounded-full bg-background shadow-lg ring-0 transition-transform",
          checked ? "translate-x-4" : "translate-x-0",
        )}
      />
    </button>
  );
}

// ── Control card ──────────────────────────────────────────────────────────────

function ControlCard({ ctrlKey, label, desc, checked, onChange, disabled }: {
  ctrlKey: string; label: string; desc: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean;
}) {
  return (
    <div className={cn(
      "flex items-start justify-between gap-3 rounded-lg border p-3 transition-colors",
      checked ? "border-primary/40 bg-primary/5" : "border-border bg-muted/20",
    )}>
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium"><code>{ctrlKey}</code> — {label}</p>
        <p className="mt-0.5 text-xs text-muted-foreground">{desc}</p>
      </div>
      <Toggle checked={checked} onChange={onChange} disabled={disabled} />
    </div>
  );
}

// ── Approval radio ────────────────────────────────────────────────────────────

function ApprovalRadio({ value, onChange, disabled }: {
  value: ApprovalVal; onChange: (v: ApprovalVal) => void; disabled?: boolean;
}) {
  const opts: { val: ApprovalVal; label: string }[] = [
    { val: "deny", label: P.approvalOff },
    { val: "stamp", label: P.approvalStamp },
    { val: "elicit", label: P.approvalInbox },
  ];
  return (
    <div className="flex gap-2 flex-wrap">
      {opts.map(({ val, label }) => (
        <label key={val} className={cn(
          "inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm cursor-pointer transition-colors",
          value === val ? "bg-primary text-primary-foreground border-primary" : "hover:bg-muted border-border",
          disabled && "cursor-not-allowed opacity-50",
        )}>
          <input
            type="radio"
            name="approval"
            value={val}
            checked={value === val}
            onChange={() => onChange(val)}
            disabled={disabled}
            className="sr-only"
          />
          {label}
        </label>
      ))}
    </div>
  );
}

// ── Tag input (egress allowlist) ──────────────────────────────────────────────

const HOSTNAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$/;

function validHostname(h: string): boolean {
  return HOSTNAME_RE.test(h) && !h.includes("://") && !h.includes("/");
}

function TagInput({ tags, onChange, disabled }: {
  tags: string[]; onChange: (t: string[]) => void; disabled?: boolean;
}) {
  const [input, setInput] = useState("");
  const [invalid, setInvalid] = useState(false);

  const add = (raw: string) => {
    const vals = raw.split(/[,\n]+/).map((s) => s.trim()).filter(Boolean);
    const valid: string[] = [];
    let hadInvalid = false;
    for (const v of vals) {
      if (!validHostname(v)) { hadInvalid = true; continue; }
      if (!tags.includes(v) && !valid.includes(v)) valid.push(v);
    }
    setInvalid(hadInvalid);
    if (valid.length) { onChange([...tags, ...valid]); setInput(""); }
  };

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap gap-1">
        {tags.map((t, i) => (
          <span key={`${i}:${t}`} className="inline-flex items-center gap-0.5 rounded-sm border px-1 text-sm">
            <code>{t}</code>
            {!disabled && (
              <button
                type="button"
                aria-label={`${t} entfernen`}
                className="text-muted-foreground hover:text-destructive ml-0.5"
                onClick={() => onChange(tags.filter((_, j) => j !== i))}
              >
                <X className="h-2.5 w-2.5" />
              </button>
            )}
          </span>
        ))}
        {tags.length === 0 && <span className="text-sm text-muted-foreground">{P.egressEmpty}</span>}
      </div>
      {!disabled && (
        <div className="flex items-center gap-2">
          <input
            className={cn("rounded border px-2 py-1 text-sm bg-background w-56", invalid && "border-destructive")}
            placeholder={P.egressPlaceholder}
            value={input}
            onChange={(e) => { setInput(e.target.value); setInvalid(false); }}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === ",") { e.preventDefault(); add(input); }
            }}
          />
          <button
            type="button"
            disabled={!input.trim()}
            onClick={() => add(input)}
            className="rounded border px-1.5 py-0.5 hover:bg-muted disabled:opacity-40"
            aria-label="Add"
          >
            <Plus className="h-3 w-3" />
          </button>
        </div>
      )}
      {invalid && <p className="text-xs text-destructive">{P.egressInvalid}</p>}
    </div>
  );
}

// ── Profile list ──────────────────────────────────────────────────────────────

interface ProfileState { name: string; allow: string[] }

function ProfileRow({ profile, onDelete, disabled }: {
  profile: ProfileState; onDelete: () => void; disabled?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-3 rounded border px-3 py-2 bg-muted/20">
      <div className="flex-1 min-w-0">
        <p className="text-sm font-medium"><code>{profile.name}</code></p>
        <p className="mt-0.5 text-xs text-muted-foreground">
          {profile.allow.length > 0
            ? `${profile.allow.length} tool${profile.allow.length !== 1 ? "s" : ""}: ${profile.allow.slice(0, 5).join(", ")}${profile.allow.length > 5 ? ` … +${profile.allow.length - 5}` : ""}`
            : P.profileNoTools}
        </p>
      </div>
      {!disabled && (
        <button
          type="button"
          onClick={onDelete}
          className="rounded border px-1.5 py-0.5 text-xs hover:bg-destructive/10 hover:text-destructive"
        >
          {P.profileDelete}
        </button>
      )}
    </div>
  );
}

function AddProfileForm({ onAdd, onCancel }: {
  onAdd: (name: string, allow: string[]) => void; onCancel: () => void;
}) {
  const [name, setName] = useState("");
  const [toolsText, setToolsText] = useState("");
  const [nameError, setNameError] = useState(false);

  const submit = () => {
    if (!name.trim()) { setNameError(true); return; }
    const allow = toolsText.split("\n").map((s) => s.trim()).filter(Boolean);
    onAdd(name.trim(), allow);
  };

  return (
    <div className="rounded border p-3 flex flex-col gap-2 bg-muted/30 max-w-lg">
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.profileName}</label>
        <input
          className={cn("rounded border px-2 py-1 text-sm bg-background w-48", nameError && "border-destructive")}
          placeholder={P.profileNamePlaceholder}
          value={name}
          onChange={(e) => { setName(e.target.value); setNameError(false); }}
          autoFocus
        />
        {nameError && <p className="text-xs text-destructive">{P.profileNameRequired}</p>}
      </div>
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.profileTools}</label>
        <textarea
          className="rounded border px-2 py-1 text-sm bg-background w-full h-24 font-mono resize-y"
          placeholder={P.profileToolsPlaceholder}
          value={toolsText}
          onChange={(e) => setToolsText(e.target.value)}
        />
      </div>
      <div className="flex gap-2">
        <Button size="sm" onClick={submit} disabled={!name.trim()}>{P.profileAdd}</Button>
        <Button size="sm" variant="outline" onClick={onCancel}>{de.policyPage.editCancel}</Button>
      </div>
    </div>
  );
}

// ── Main editor ───────────────────────────────────────────────────────────────

type EditorState = {
  controls: Record<string, boolean>;
  approval: ApprovalVal;
  maxCalls: number;
  maxCallsPerTool: number;
  circuitBreakerThreshold: number;
  egressAllow: string[];
  profiles: ProfileState[];
};

function initState(p: Known): EditorState {
  const controls: Record<string, boolean> = {};
  for (const { key } of BOOL_CONTROLS) {
    controls[key] = boolOf(p.controls[key]);
  }
  return {
    controls,
    approval: approvalOf(p.controls["approval"]),
    maxCalls: numOf(p.limits.max_calls, 1000),
    maxCallsPerTool: numOf(p.limits.max_calls_per_tool, 100),
    circuitBreakerThreshold: 10,
    egressAllow: [...p.egress_allow],
    profiles: p.profiles.map((pr) => ({ name: pr.name, allow: [...pr.allow] })),
  };
}

function Editor({ p, d }: { p: Known; d: Dashboard }) {
  const toast = useToast();
  const [state, setState] = useState<EditorState>(() => initState(p));
  const [addingProfile, setAddingProfile] = useState(false);
  const [applying, setApplying] = useState(false);
  const [applyError, setApplyError] = useState<string | null>(null);

  // reset when fresh policy arrives
  useEffect(() => { setState(initState(p)); }, [p]);

  const disabled = !d.configEditable;

  const setControl = (key: string, val: boolean) =>
    setState((s) => ({ ...s, controls: { ...s.controls, [key]: val } }));

  const reset = () => { setState(initState(p)); setApplyError(null); };

  const apply = useCallback(async () => {
    setApplying(true);
    setApplyError(null);
    try {
      // 1. apply controls (all booleans + approval in one call)
      const ctrlUpdate: Record<string, unknown> = { approval: state.approval };
      for (const { key } of BOOL_CONTROLS) ctrlUpdate[key] = state.controls[key];
      await d.transport.updateControls(ctrlUpdate as Parameters<typeof d.transport.updateControls>[0]);

      // 2. apply gateway fields (thresholds + egress)
      await d.transport.updateGateway({
        max_calls: state.maxCalls,
        max_calls_per_tool: state.maxCallsPerTool,
        egress_allow: state.egressAllow,
      });

      // 3. sync profiles: delete removed, update changed, add new
      const origNames = new Set(p.profiles.map((pr) => pr.name));
      const newNames = new Set(state.profiles.map((pr) => pr.name));

      for (const orig of p.profiles) {
        if (!newNames.has(orig.name)) await d.transport.deleteProfile(orig.name);
      }
      for (const np of state.profiles) {
        const orig = p.profiles.find((pr) => pr.name === np.name);
        if (!orig) {
          await d.transport.addProfile(np.name, np.allow);
        } else if (orig.allow.join(",") !== np.allow.join(",")) {
          await d.transport.updateProfile(np.name, np.allow);
        }
      }

      void origNames; // used above in delete loop

      toast.show(P.appliedOk, "ok");
      d.reload();
    } catch {
      const msg = P.appliedErr;
      setApplyError(msg);
      toast.show(msg, "error");
    } finally {
      setApplying(false);
    }
  }, [state, p, d, toast]);

  return (
    <div className="flex flex-col gap-6 pb-20">
      {!d.configEditable && (
        <Note tone="muted">{P.readOnly}</Note>
      )}

      {/* Section 1 — Controls */}
      <section aria-labelledby="pe-ctrl-h" className="flex flex-col gap-3">
        <h2 id="pe-ctrl-h" className="label-caps text-[15px] font-bold">{P.sectionControls}</h2>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {BOOL_CONTROLS.map(({ key, label, desc }) => (
            <ControlCard
              key={key}
              ctrlKey={key}
              label={label}
              desc={desc}
              checked={state.controls[key] ?? false}
              onChange={(v) => setControl(key, v)}
              disabled={disabled}
            />
          ))}
        </div>
        <div className="rounded-lg border p-3 bg-muted/20">
          <p className="text-sm font-medium mb-2">
            <code>approval</code> — {P.controls.approval}
          </p>
          <ApprovalRadio value={state.approval} onChange={(v) => setState((s) => ({ ...s, approval: v }))} disabled={disabled} />
        </div>
      </section>

      {/* Section 2 — Thresholds */}
      <section aria-labelledby="pe-thr-h" className="flex flex-col gap-3">
        <h2 id="pe-thr-h" className="label-caps text-[15px] font-bold">{P.sectionThresholds}</h2>
        <Card>
          <CardContent className="flex flex-col gap-4 pt-4">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="flex flex-col gap-1">
                <label className="text-sm font-medium" htmlFor="pe-max-calls">
                  <code>max_calls</code>
                </label>
                <input
                  id="pe-max-calls"
                  type="number"
                  min={1} max={10000} step={50}
                  value={state.maxCalls}
                  disabled={disabled}
                  onChange={(e) => setState((s) => ({ ...s, maxCalls: Math.max(1, parseInt(e.target.value, 10) || 1) }))}
                  className="rounded border px-2 py-1.5 text-sm bg-background w-32 disabled:opacity-50"
                />
              </div>
              <div className="flex flex-col gap-1">
                <label className="text-sm font-medium" htmlFor="pe-max-cpt">
                  <code>max_calls_per_tool</code>
                </label>
                <input
                  id="pe-max-cpt"
                  type="number"
                  min={1} max={1000} step={10}
                  value={state.maxCallsPerTool}
                  disabled={disabled}
                  onChange={(e) => setState((s) => ({ ...s, maxCallsPerTool: Math.max(1, parseInt(e.target.value, 10) || 1) }))}
                  className="rounded border px-2 py-1.5 text-sm bg-background w-32 disabled:opacity-50"
                />
              </div>
              {state.controls["circuit_breaker"] && (
                <div className="flex flex-col gap-1">
                  <label className="text-sm font-medium" htmlFor="pe-cb-thr">
                    <code>circuit_breaker_threshold</code>
                  </label>
                  <input
                    id="pe-cb-thr"
                    type="number"
                    min={1} max={50} step={1}
                    value={state.circuitBreakerThreshold}
                    disabled={disabled}
                    onChange={(e) => setState((s) => ({ ...s, circuitBreakerThreshold: Math.max(1, parseInt(e.target.value, 10) || 1) }))}
                    className="rounded border px-2 py-1.5 text-sm bg-background w-24 disabled:opacity-50"
                  />
                </div>
              )}
            </div>
          </CardContent>
        </Card>
      </section>

      {/* Section 3 — Egress allowlist */}
      <section aria-labelledby="pe-egress-h" className="flex flex-col gap-3">
        <h2 id="pe-egress-h" className="label-caps text-[15px] font-bold">{P.sectionEgress}</h2>
        <Card>
          <CardContent className="pt-4">
            <TagInput
              tags={state.egressAllow}
              onChange={(t) => setState((s) => ({ ...s, egressAllow: t }))}
              disabled={disabled}
            />
          </CardContent>
        </Card>
      </section>

      {/* Section 4 — Profiles */}
      <section aria-labelledby="pe-prof-h" className="flex flex-col gap-3">
        <h2 id="pe-prof-h" className="label-caps text-[15px] font-bold">{P.sectionProfiles}</h2>
        <div className="flex flex-col gap-2">
          {state.profiles.map((pr, i) => (
            <ProfileRow
              key={`${i}:${pr.name}`}
              profile={pr}
              onDelete={() => setState((s) => ({ ...s, profiles: s.profiles.filter((_, j) => j !== i) }))}
              disabled={disabled}
            />
          ))}
          {state.profiles.length === 0 && (
            <p className="text-sm text-muted-foreground">{P.profilesEmpty}</p>
          )}
        </div>
        {!disabled && !addingProfile && (
          <Button variant="outline" size="sm" className="self-start" onClick={() => setAddingProfile(true)}>
            <Plus className="h-3.5 w-3.5 mr-1" />{P.profileAddBtn}
          </Button>
        )}
        {addingProfile && (
          <AddProfileForm
            onAdd={(name, allow) => {
              setState((s) => ({ ...s, profiles: [...s.profiles, { name, allow }] }));
              setAddingProfile(false);
            }}
            onCancel={() => setAddingProfile(false)}
          />
        )}
      </section>

      {/* Section 5 — Apply bar */}
      {d.configEditable && (
        <div className="fixed bottom-0 left-0 right-0 z-30 border-t bg-card/95 backdrop-blur-sm px-4 py-3 lg:pl-72">
          <div className="mx-auto flex max-w-[1400px] items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <Button onClick={() => void apply()} disabled={applying}>
                {applying ? de.policyPage.editSaving : P.apply}
              </Button>
              <button
                type="button"
                onClick={reset}
                disabled={applying}
                className="text-sm text-muted-foreground underline underline-offset-4 hover:text-foreground disabled:opacity-50"
              >
                {P.reset}
              </button>
            </div>
            {applyError && (
              <p className="text-sm text-destructive">{applyError}</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

// ── Page entry ────────────────────────────────────────────────────────────────

export function PolicyEditorPage({ d }: { d: Dashboard }) {
  const p = usePolicy(d, true);
  if (p === null) return <p className="text-sm text-muted-foreground">{de.policyPage.loading}</p>;
  if ("error" in p) return <Note>{de.policyPage.error}</Note>;
  if (!p.known) return <Note>{de.policyPage.unknown}</Note>;
  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{P.lead}</PageIntro>
      <Editor p={p} d={d} />
    </div>
  );
}
