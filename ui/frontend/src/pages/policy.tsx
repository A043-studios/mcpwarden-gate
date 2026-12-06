// Policy view: what /api/v1/policy says (read once by the server at its start). Start commands are masked by the server
// (a heuristic, the page says so); of env only the names exist. Every cut is a visible number.
// With --policy (configEditable), gateway fields, controls and profiles can be edited directly.
import { useCallback, useEffect, useRef, useState } from "react";
import { Check, Pencil, Plus, X } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import { formatInt } from "@/lib/format";
import type { PolicyView } from "@/lib/types";
import { cn } from "@/lib/utils";
import { NetError, type Transport, type GatewayUpdate, type ControlsUpdate, type ToolPolicy, type ToolEffect } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Kv, LabelChips, Note, PageIntro } from "@/components/bits";

const cut = (n: number | undefined, what: string) => (n && n > 0 ? <Note>{de.policyPage.cut(formatInt(n), what)}</Note> : null);
const P = de.policyPage;

type Known = Extract<PolicyView, { known: true }>;

// ── Diff preview ──────────────────────────────────────────────────────────────

function DiffPreview({ oldVal, newVal, onConfirm, onCancel, saving }: {
  oldVal: string; newVal: string;
  onConfirm: () => void; onCancel: () => void; saving: boolean;
}) {
  return (
    <span className="inline-flex flex-col gap-1">
      <span className="rounded border px-2 py-1 font-mono text-xs bg-muted/40 flex flex-col gap-0.5 min-w-[12rem]">
        <span className="text-destructive/80"><span className="select-none">− </span>{oldVal || "–"}</span>
        <span className="text-ok"><span className="select-none">+ </span>{newVal || "–"}</span>
      </span>
      <span className="inline-flex items-center gap-1">
        <button onClick={onConfirm} disabled={saving}
          className="rounded border px-1.5 py-0.5 text-xs hover:bg-muted disabled:opacity-50">
          {saving ? P.editSaving : P.diffConfirm}
        </button>
        <button onClick={onCancel} disabled={saving}
          className="rounded border px-1.5 py-0.5 text-xs hover:bg-muted disabled:opacity-50">
          {P.diffCancel}
        </button>
      </span>
    </span>
  );
}

// ── Editable value components ─────────────────────────────────────────────────

function EditableTextValue({ value, updateKey, type, transport, onSaved }: {
  value: string;
  updateKey: "owner" | "max_calls" | "max_calls_per_tool";
  type: "text" | "number";
  transport: Transport;
  onSaved: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [inputVal, setInputVal] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const startEdit = () => { setInputVal(value); setEditing(true); setError(false); setConfirming(false); };
  const cancel = () => { setEditing(false); setError(false); setConfirming(false); };

  const save = useCallback(async () => {
    setSaving(true);
    setError(false);
    try {
      const val: GatewayUpdate = type === "number"
        ? { [updateKey]: parseInt(inputVal, 10) } as GatewayUpdate
        : { [updateKey]: inputVal } as GatewayUpdate;
      await transport.updateGateway(val);
      setEditing(false);
      onSaved();
    } catch {
      setError(true);
    } finally {
      setSaving(false);
    }
  }, [inputVal, type, updateKey, transport, onSaved]);

  if (editing) {
    if (confirming) {
      return (
        <span className="inline-flex flex-col gap-1">
          <DiffPreview
            oldVal={value}
            newVal={inputVal}
            onConfirm={() => void save()}
            onCancel={() => setConfirming(false)}
            saving={saving}
          />
          {error && <span className="text-xs text-destructive">{P.saveError}</span>}
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1">
        <input
          type={type}
          value={inputVal}
          onChange={(e) => setInputVal(e.target.value)}
          disabled={saving}
          className="rounded border px-2 py-0.5 text-sm bg-background w-48"
          onKeyDown={(e) => { if (e.key === "Escape") cancel(); if (e.key === "Enter") setConfirming(true); }}
          autoFocus
          min={type === "number" ? 1 : undefined}
          max={type === "number" ? 10000 : undefined}
        />
        <button onClick={() => setConfirming(true)} disabled={saving} aria-label={P.editSave} className="rounded border px-1.5 py-0.5 hover:bg-muted disabled:opacity-50">
          <Check className="h-3 w-3" />
        </button>
        <button onClick={cancel} aria-label={P.editCancel} className="rounded border px-1.5 py-0.5 hover:bg-muted">
          <X className="h-3 w-3" />
        </button>
        {error && <span className="text-xs text-destructive ml-1">{P.saveError}</span>}
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1 group">
      <span>{value || "–"}</span>
      <button onClick={startEdit} aria-label={P.edit} className="opacity-0 group-hover:opacity-100 transition-opacity rounded p-0.5 hover:bg-muted">
        <Pencil className="h-3 w-3" />
      </button>
    </span>
  );
}

function EditableTagsValue({ items, addPlaceholder, updateKey, transport, onSaved }: {
  items: string[];
  addPlaceholder: string;
  updateKey: "egress_allow" | "initial_labels";
  transport: Transport;
  onSaved: () => void;
}) {
  const [addVal, setAddVal] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);
  const [pendingList, setPendingList] = useState<string[] | null>(null);

  const saveList = useCallback(async (newItems: string[]) => {
    setSaving(true);
    setError(false);
    try {
      await transport.updateGateway({ [updateKey]: newItems } as GatewayUpdate);
      onSaved();
    } catch {
      setError(true);
    } finally {
      setSaving(false);
      setPendingList(null);
    }
  }, [transport, updateKey, onSaved]);

  const requestSave = (newItems: string[]) => { setPendingList(newItems); };

  if (pendingList !== null) {
    return (
      <span className="inline-flex flex-col gap-1">
        <DiffPreview
          oldVal={items.join(", ") || "–"}
          newVal={pendingList.join(", ") || "–"}
          onConfirm={() => void saveList(pendingList)}
          onCancel={() => setPendingList(null)}
          saving={saving}
        />
        {error && <span className="text-xs text-destructive">{P.saveError}</span>}
      </span>
    );
  }

  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      {items.map((x, i) => (
        <span key={`${i}:${x}`} className="inline-flex items-center gap-0.5 rounded-sm border px-1 text-sm">
          <code>{x}</code>
          <button
            type="button"
            aria-label={`${x} entfernen`}
            disabled={saving}
            className="text-muted-foreground hover:text-destructive disabled:opacity-50 ml-0.5"
            onClick={() => requestSave(items.filter((_, j) => j !== i))}
          >
            <X className="h-2.5 w-2.5" />
          </button>
        </span>
      ))}
      {items.length === 0 && <span className="text-muted-foreground text-sm">{P.allowEmpty}</span>}
      <span className="inline-flex items-center gap-1">
        <input
          className="rounded border px-2 py-0.5 text-xs w-36 bg-background"
          placeholder={addPlaceholder}
          value={addVal}
          onChange={(e) => setAddVal(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              const v = addVal.trim();
              if (v && !items.includes(v)) { requestSave([...items, v]); setAddVal(""); }
            }
          }}
          disabled={saving}
        />
        <button
          type="button"
          disabled={saving || !addVal.trim()}
          aria-label="Add"
          className="rounded border px-1.5 py-0.5 hover:bg-muted disabled:opacity-40"
          onClick={() => {
            const v = addVal.trim();
            if (v && !items.includes(v)) { requestSave([...items, v]); setAddVal(""); }
          }}
        >
          <Plus className="h-3 w-3" />
        </button>
      </span>
      {saving && <span className="text-xs text-muted-foreground">{P.editSaving}</span>}
      {error && <span className="text-xs text-destructive">{P.saveError}</span>}
    </span>
  );
}

// ── Controls row ──────────────────────────────────────────────────────────────

function ControlRow({ name, value, transport, onSaved, configEditable }: {
  name: string; value: unknown; transport: Transport; onSaved: () => void; configEditable: boolean;
}) {
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);

  const save = useCallback(async (update: ControlsUpdate) => {
    setSaving(true);
    setError(false);
    try {
      await transport.updateControls(update);
      onSaved();
    } catch {
      setError(true);
    } finally {
      setSaving(false);
    }
  }, [transport, onSaved]);

  const readonlyCell = value === true ? P.on : value === false ? <strong>{P.off}</strong> : String(value);

  if (!configEditable) {
    return (
      <TableRow>
        <TableCell><code>{name}</code></TableCell>
        <TableCell>{readonlyCell}</TableCell>
      </TableRow>
    );
  }

  if (name === "approval") {
    const current = String(value);
    return (
      <TableRow>
        <TableCell><code>{name}</code></TableCell>
        <TableCell>
          <span className="inline-flex items-center gap-1">
            {(["elicit", "deny", "stamp"] as const).map((opt) => (
              <button
                key={opt}
                disabled={saving}
                className={cn(
                  "rounded px-2 py-0.5 text-xs border transition-colors disabled:opacity-50",
                  current === opt
                    ? "bg-primary text-primary-foreground border-primary"
                    : "hover:bg-muted border-border"
                )}
                onClick={() => void save({ approval: opt })}
              >{opt}</button>
            ))}
            {error && <span className="ml-1 text-xs text-destructive">{P.saveError}</span>}
          </span>
        </TableCell>
      </TableRow>
    );
  }

  if (typeof value === "boolean") {
    return (
      <TableRow>
        <TableCell><code>{name}</code></TableCell>
        <TableCell>
          <span className="inline-flex items-center gap-1">
            <button
              disabled={saving}
              className={cn(
                "rounded px-2 py-0.5 text-xs border transition-colors hover:bg-muted disabled:opacity-50",
                !value && "font-bold"
              )}
              onClick={() => void save({ [name]: !value } as ControlsUpdate)}
            >
              {value ? P.on : P.off}
            </button>
            {error && <span className="ml-1 text-xs text-destructive">{P.saveError}</span>}
          </span>
        </TableCell>
      </TableRow>
    );
  }

  return (
    <TableRow>
      <TableCell><code>{name}</code></TableCell>
      <TableCell>{readonlyCell}</TableCell>
    </TableRow>
  );
}

// ── Add profile form ──────────────────────────────────────────────────────────

function AddProfileForm({ transport, onSaved, onCancel }: {
  transport: Transport; onSaved: () => void; onCancel: () => void;
}) {
  const [name, setName] = useState("");
  const [allowText, setAllowText] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<"exists" | "error" | null>(null);

  const save = useCallback(async () => {
    if (!name.trim() || saving) return;
    setSaving(true);
    setError(null);
    const allow = allowText.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await transport.addProfile(name.trim(), allow);
      onSaved();
    } catch (e) {
      setError(e instanceof NetError && e.status === 409 ? "exists" : "error");
    } finally {
      setSaving(false);
    }
  }, [name, allowText, saving, transport, onSaved]);

  return (
    <div className="rounded border p-3 flex flex-col gap-2 bg-muted/30 self-start w-full max-w-lg">
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.profileName}</label>
        <input
          className="rounded border px-2 py-1 text-sm bg-background w-48"
          placeholder="z. B. inbox_summary"
          value={name}
          onChange={(e) => setName(e.target.value)}
          disabled={saving}
          autoFocus
        />
      </div>
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.profileAllow}</label>
        <input
          className="rounded border px-2 py-1 text-sm bg-background w-full"
          placeholder="mail.read_inbox, mail.send_email"
          value={allowText}
          onChange={(e) => setAllowText(e.target.value)}
          disabled={saving}
          onKeyDown={(e) => { if (e.key === "Enter") void save(); }}
        />
      </div>
      {error === "exists" && <p className="text-xs text-destructive">{P.profileExists}</p>}
      {error === "error" && <p className="text-xs text-destructive">{P.profileError}</p>}
      <div className="flex gap-2">
        <Button size="sm" onClick={() => void save()} disabled={saving || !name.trim()}>
          {saving ? P.editSaving : P.editSave}
        </Button>
        <Button size="sm" variant="outline" onClick={onCancel} disabled={saving}>{P.editCancel}</Button>
      </div>
    </div>
  );
}

// ── Delete confirm ────────────────────────────────────────────────────────────

function DeleteConfirmButton({ label, confirmLabel, onConfirm }: {
  label: string; confirmLabel: string; onConfirm: () => Promise<void>;
}) {
  const [confirming, setConfirming] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);

  if (!confirming) {
    return (
      <button type="button" onClick={() => setConfirming(true)}
        className="rounded border px-1.5 py-0.5 text-xs hover:bg-destructive/10 hover:text-destructive">
        {label}
      </button>
    );
  }

  return (
    <span className="inline-flex items-center gap-1">
      <span className="text-xs">{confirmLabel}</span>
      <button type="button" disabled={saving}
        className="rounded border px-1.5 py-0.5 text-xs bg-destructive text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
        onClick={async () => {
          setSaving(true); setError(false);
          try { await onConfirm(); } catch { setError(true); setSaving(false); }
        }}>{saving ? P.editSaving : P.yes}</button>
      <button type="button" disabled={saving} className="rounded border px-1.5 py-0.5 text-xs hover:bg-muted disabled:opacity-50"
        onClick={() => setConfirming(false)}>{P.editCancel}</button>
      {error && <span className="text-xs text-destructive">{P.deleteError}</span>}
    </span>
  );
}

// ── Editable profile row ───────────────────────────────────────────────────────

function EditableProfileRow({ name, allow, allowTruncated, transport, onSaved }: {
  name: string; allow: string[]; allowTruncated?: number; transport: Transport; onSaved: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const [allowText, setAllowText] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState(false);

  const save = useCallback(async () => {
    setSaving(true); setError(false);
    const newAllow = allowText.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await transport.updateProfile(name, newAllow);
      setEditing(false); onSaved();
    } catch { setError(true); }
    finally { setSaving(false); }
  }, [name, allowText, transport, onSaved]);

  if (editing) {
    return (
      <TableRow>
        <TableCell><code>{name}</code></TableCell>
        <TableCell colSpan={2}>
          <div className="flex flex-col gap-1">
            <input
              className="rounded border px-2 py-1 text-sm bg-background w-full"
              value={allowText}
              onChange={(e) => setAllowText(e.target.value)}
              disabled={saving} autoFocus
              onKeyDown={(e) => { if (e.key === "Escape") setEditing(false); if (e.key === "Enter") void save(); }}
            />
            <span className="inline-flex items-center gap-1">
              <button onClick={() => void save()} disabled={saving} className="rounded border px-1.5 py-0.5 hover:bg-muted disabled:opacity-50">
                {saving ? <span className="text-xs">{P.editSaving}</span> : <Check className="h-3 w-3" />}
              </button>
              <button onClick={() => setEditing(false)} className="rounded border px-1.5 py-0.5 hover:bg-muted">
                <X className="h-3 w-3" />
              </button>
              {error && <span className="text-xs text-destructive">{P.profileError}</span>}
            </span>
          </div>
        </TableCell>
      </TableRow>
    );
  }

  return (
    <TableRow>
      <TableCell><code>{name}</code></TableCell>
      <TableCell className="group">
        <span className="inline-flex items-center gap-1">
          <span>{allow.join(", ") || "–"}{allowTruncated ? P.allowCutProfile(formatInt(allowTruncated)) : ""}</span>
          <button onClick={() => { setAllowText(allow.join(", ")); setEditing(true); }} aria-label={P.edit}
            className="opacity-0 group-hover:opacity-100 transition-opacity rounded p-0.5 hover:bg-muted">
            <Pencil className="h-3 w-3" />
          </button>
        </span>
      </TableCell>
      <TableCell>
        <DeleteConfirmButton
          label={P.deleteProfile}
          confirmLabel={P.deleteProfileConfirm(name)}
          onConfirm={async () => { await transport.deleteProfile(name); onSaved(); }}
        />
      </TableCell>
    </TableRow>
  );
}

// ── Tool policy form ───────────────────────────────────────────────────────────

function ToolPolicyForm({ server, initial, transport, onSaved, onCancel }: {
  server: string;
  initial?: { tool: string; effect?: string; labels?: string[]; recipient_args?: string[]; path_args?: string[]; owner_reply_ok?: boolean };
  transport: Transport;
  onSaved: () => void;
  onCancel: () => void;
}) {
  const isEdit = initial != null;
  const [tool, setTool] = useState(initial?.tool ?? "");
  const [effect, setEffect] = useState<ToolEffect | "">(initial?.effect as ToolEffect | "" ?? "");
  const [labels, setLabels] = useState((initial?.labels ?? []).join(", "));
  const [recipientArgs, setRecipientArgs] = useState((initial?.recipient_args ?? []).join(", "));
  const [pathArgs, setPathArgs] = useState((initial?.path_args ?? []).join(", "));
  const [ownerReplyOk, setOwnerReplyOk] = useState(initial?.owner_reply_ok ?? false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<"exists" | "error" | null>(null);

  const save = useCallback(async () => {
    if (!tool.trim() || saving) return;
    setSaving(true); setError(null);
    const policy: ToolPolicy = {};
    if (effect) policy.effect = effect;
    const lArr = labels.split(",").map((s) => s.trim()).filter(Boolean);
    if (lArr.length) policy.labels = lArr;
    const rArr = recipientArgs.split(",").map((s) => s.trim()).filter(Boolean);
    if (rArr.length) policy.recipient_args = rArr;
    const pArr = pathArgs.split(",").map((s) => s.trim()).filter(Boolean);
    if (pArr.length) policy.path_args = pArr;
    if (ownerReplyOk) policy.owner_reply_ok = true;
    try {
      if (isEdit) await transport.updateToolPolicy(server, tool.trim(), policy);
      else await transport.addToolPolicy(server, tool.trim(), policy);
      onSaved();
    } catch (e) {
      setError(e instanceof NetError && e.status === 409 ? "exists" : "error");
    } finally { setSaving(false); }
  }, [tool, effect, labels, recipientArgs, pathArgs, ownerReplyOk, server, isEdit, saving, transport, onSaved]);

  return (
    <div className="rounded border p-3 flex flex-col gap-2 bg-muted/30 w-full max-w-lg">
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.toolPolicyTool}</label>
        <input className="rounded border px-2 py-1 text-sm bg-background w-48" value={tool}
          onChange={(e) => setTool(e.target.value)} disabled={saving || isEdit} autoFocus={!isEdit} />
      </div>
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.toolPolicyEffect}</label>
        <select className="rounded border px-2 py-1 text-sm bg-background w-48" value={effect}
          onChange={(e) => setEffect(e.target.value as ToolEffect | "")} disabled={saving}>
          <option value="">–</option>
          <option value="none">{P.effectNone}</option>
          <option value="state">{P.effectState}</option>
          <option value="destructive">{P.effectDestructive}</option>
          <option value="communication">{P.effectCommunication}</option>
        </select>
      </div>
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.toolPolicyLabels}</label>
        <input className="rounded border px-2 py-1 text-sm bg-background w-full" value={labels}
          onChange={(e) => setLabels(e.target.value)} disabled={saving} />
      </div>
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.toolPolicyRecipientArgs}</label>
        <input className="rounded border px-2 py-1 text-sm bg-background w-full" value={recipientArgs}
          onChange={(e) => setRecipientArgs(e.target.value)} disabled={saving} />
      </div>
      <div className="flex flex-col gap-1">
        <label className="text-xs font-medium text-muted-foreground">{P.toolPolicyPathArgs}</label>
        <input className="rounded border px-2 py-1 text-sm bg-background w-full" value={pathArgs}
          onChange={(e) => setPathArgs(e.target.value)} disabled={saving} />
      </div>
      <label className="inline-flex items-center gap-2 text-sm">
        <input type="checkbox" checked={ownerReplyOk} onChange={(e) => setOwnerReplyOk(e.target.checked)} disabled={saving} />
        {P.toolPolicyOwnerReplyOk}
      </label>
      {error === "exists" && <p className="text-xs text-destructive">{P.toolPolicyExists}</p>}
      {error === "error" && <p className="text-xs text-destructive">{P.toolPolicyError}</p>}
      <div className="flex gap-2">
        <Button size="sm" onClick={() => void save()} disabled={saving || !tool.trim()}>
          {saving ? P.editSaving : P.editSave}
        </Button>
        <Button size="sm" variant="outline" onClick={onCancel} disabled={saving}>{P.editCancel}</Button>
      </div>
    </div>
  );
}

// ── Main View ─────────────────────────────────────────────────────────────────

function View({ p, configEditable, transport, onSaved }: {
  p: Known;
  configEditable: boolean;
  transport: Transport;
  onSaved: () => void;
}) {
  const [addingProfile, setAddingProfile] = useState(false);
  // server name → open tool-policy form state: null = closed, "add" = new, tool name = editing that tool
  const [toolPolicyOpen, setToolPolicyOpen] = useState<Record<string, string | null>>({});

  return (
    <div className="flex flex-col gap-4">
      <PageIntro>{P.masking}</PageIntro>
      {p.size_truncated ? <Note>{P.size}</Note> : null}
      <Card>
        <CardContent>
          <dl className="flex flex-col gap-2 text-sm">
            {configEditable ? (
              <>
                <Kv k={P.kv.owner}>
                  <EditableTextValue value={p.owner || ""} updateKey="owner" type="text" transport={transport} onSaved={onSaved} />
                </Kv>
                <Kv k={P.kv.allow}>
                  <EditableTagsValue items={p.egress_allow} addPlaceholder={P.addDomain} updateKey="egress_allow" transport={transport} onSaved={onSaved} />
                </Kv>
                <Kv k={P.kv.labels}>
                  <EditableTagsValue items={p.initial_labels} addPlaceholder={P.addLabel} updateKey="initial_labels" transport={transport} onSaved={onSaved} />
                </Kv>
                <Kv k="max_calls">
                  <EditableTextValue value={String(p.limits.max_calls)} updateKey="max_calls" type="number" transport={transport} onSaved={onSaved} />
                </Kv>
                <Kv k="max_calls_per_tool">
                  <EditableTextValue value={String(p.limits.max_calls_per_tool)} updateKey="max_calls_per_tool" type="number" transport={transport} onSaved={onSaved} />
                </Kv>
              </>
            ) : (
              <>
                <Kv k={P.kv.owner}>{p.owner || "–"}</Kv>
                <Kv k={P.kv.allow}>
                  {p.egress_allow.length
                    ? <span className="inline-flex flex-wrap gap-1">{p.egress_allow.map((x, i) => <code key={`${i}:${x}`} className="rounded-sm border px-1">{x}</code>)}</span>
                    : P.allowEmpty}
                </Kv>
                <Kv k={P.kv.labels}><LabelChips labels={p.initial_labels} /></Kv>
                <Kv k={P.kv.limits}>{P.limits(formatInt(p.limits.max_calls), formatInt(p.limits.max_calls_per_tool), formatInt(p.limits.max_rejected), formatInt(p.limits.approval_timeout))}</Kv>
              </>
            )}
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
                return <ControlRow key={k} name={k} value={v} transport={transport} onSaved={onSaved} configEditable={configEditable} />;
              })}
            </TableBody>
          </Table>
        </CardContent></Card>
      </section>

      <section aria-labelledby="srv-h" className="flex flex-col gap-3">
        <h2 id="srv-h" className="label-caps text-[15px] font-bold">{P.servers}</h2>
        {configEditable && <Note>{P.lockfileNote}</Note>}
        {p.servers.map((s, i) => {
          const tpOpen = toolPolicyOpen[s.name] ?? null;
          const editingTool = tpOpen && tpOpen !== "add" ? s.tools.find((t) => t.name === tpOpen) : undefined;
          return (
            <Card key={`${i}:${s.name}`} aria-label={`${P.servers} ${s.name}`}>
              <CardHeader>
                <CardTitle className="normal-case tracking-normal flex items-center justify-between gap-2">
                  <span>
                    <span className="font-bold">{s.name}</span>{" "}
                    <span className="font-normal text-muted-foreground">({s.trust === "internal" ? P.trustInternal : P.trustThird})</span>
                  </span>
                  {configEditable && (
                    <DeleteConfirmButton
                      label={P.deleteServer}
                      confirmLabel={P.deleteServerConfirm(s.name)}
                      onConfirm={async () => { await transport.deleteServer(s.name); onSaved(); }}
                    />
                  )}
                </CardTitle>
              </CardHeader>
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
                    <TableHeader>
                      <TableRow>
                        <TableHead>{P.toolCols.tool}</TableHead>
                        <TableHead>{P.toolCols.effect}</TableHead>
                        <TableHead>{P.toolCols.labels}</TableHead>
                        <TableHead>{P.toolCols.recipients}</TableHead>
                        <TableHead>{P.toolCols.paths}</TableHead>
                        <TableHead>{P.toolCols.owner}</TableHead>
                        {configEditable && <TableHead />}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {s.tools.map((t, j) => (
                        <TableRow key={`${j}:${t.name}`}>
                          <TableCell><code>{t.name}</code></TableCell>
                          <TableCell>{t.effect || <span className="text-muted-foreground">{P.byDefault}</span>}</TableCell>
                          <TableCell><LabelChips labels={t.labels} none={P.byTrust} /></TableCell>
                          <TableCell>{t.recipient_args.join(", ") || "–"}</TableCell>
                          <TableCell>{(t.path_args ?? []).join(", ") || "–"}</TableCell>
                          <TableCell>{t.owner_reply_ok ? P.yes : P.no}</TableCell>
                          {configEditable && (
                            <TableCell>
                              <button
                                type="button"
                                aria-label={P.edit}
                                onClick={() => setToolPolicyOpen((prev) => ({ ...prev, [s.name]: tpOpen === t.name ? null : t.name }))}
                                className="rounded p-0.5 hover:bg-muted text-muted-foreground hover:text-foreground"
                              >
                                <Pencil className="h-3 w-3" />
                              </button>
                            </TableCell>
                          )}
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                ) : <p className="text-sm text-muted-foreground">{P.noTools}</p>}
                {cut(s.tools_truncated, P.toolsCut)}
                {configEditable && tpOpen === "add" && (
                  <ToolPolicyForm
                    server={s.name}
                    transport={transport}
                    onSaved={() => { setToolPolicyOpen((prev) => ({ ...prev, [s.name]: null })); onSaved(); }}
                    onCancel={() => setToolPolicyOpen((prev) => ({ ...prev, [s.name]: null }))}
                  />
                )}
                {configEditable && tpOpen && tpOpen !== "add" && editingTool && (
                  <ToolPolicyForm
                    server={s.name}
                    initial={{ tool: editingTool.name, effect: editingTool.effect ?? undefined, labels: editingTool.labels ?? undefined, recipient_args: editingTool.recipient_args, path_args: editingTool.path_args ?? [], owner_reply_ok: editingTool.owner_reply_ok }}
                    transport={transport}
                    onSaved={() => { setToolPolicyOpen((prev) => ({ ...prev, [s.name]: null })); onSaved(); }}
                    onCancel={() => setToolPolicyOpen((prev) => ({ ...prev, [s.name]: null }))}
                  />
                )}
                {configEditable && !tpOpen && (
                  <Button variant="outline" size="sm" className="self-start"
                    onClick={() => setToolPolicyOpen((prev) => ({ ...prev, [s.name]: "add" }))}>
                    <Plus className="h-3.5 w-3.5 mr-1" />{P.addToolPolicy}
                  </Button>
                )}
              </CardContent>
            </Card>
          );
        })}
        {cut(p.servers_truncated, P.serversCut)}
      </section>

      <section aria-labelledby="prof-h" className="flex flex-col gap-2">
        <h2 id="prof-h" className="label-caps text-[15px] font-bold">{P.profiles}</h2>
        <Card><CardContent>
          <Table label={P.profiles}>
            <TableHeader>
              <TableRow>
                <TableHead>{P.profileCols.name}</TableHead>
                <TableHead>{P.profileCols.allow}</TableHead>
                {configEditable && <TableHead />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {p.profiles.map((pr, i) => configEditable ? (
                <EditableProfileRow
                  key={`${i}:${pr.name}`}
                  name={pr.name}
                  allow={pr.allow}
                  allowTruncated={pr.allow_truncated}
                  transport={transport}
                  onSaved={onSaved}
                />
              ) : (
                <TableRow key={`${i}:${pr.name}`}>
                  <TableCell><code>{pr.name}</code></TableCell>
                  <TableCell>{pr.allow.join(", ") || "–"}{pr.allow_truncated && pr.allow_truncated > 0 ? P.allowCutProfile(formatInt(pr.allow_truncated)) : ""}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent></Card>
        {cut(p.profiles_truncated, P.profilesCut)}
        {configEditable && !addingProfile && (
          <Button variant="outline" size="sm" className="self-start" onClick={() => setAddingProfile(true)}>
            <Plus className="h-3.5 w-3.5 mr-1" />{P.addProfileBtn}
          </Button>
        )}
        {addingProfile && (
          <AddProfileForm
            transport={transport}
            onSaved={() => { setAddingProfile(false); onSaved(); }}
            onCancel={() => setAddingProfile(false)}
          />
        )}
      </section>
    </div>
  );
}

function ReloadHowDialog({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const [copied, setCopied] = useState(false);
  useEffect(() => { ref.current?.showModal(); }, []);
  const close = () => { ref.current?.close(); onClose(); };
  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(P.restartHowSighupCmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* clipboard blocked */ }
  }, []);
  return (
    <dialog ref={ref} onClose={onClose}
      className="m-auto w-full max-w-lg rounded-xl border bg-card p-0 text-card-foreground shadow-2xl backdrop:bg-black/55">
      <div className="flex items-center justify-between border-b px-5 py-4">
        <h2 className="text-[15px] font-semibold">{P.restartHowTitle}</h2>
        <button type="button" onClick={close} aria-label={P.restartHowClose}
          className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors">
          <X aria-hidden className="size-4" />
        </button>
      </div>
      <div className="flex flex-col gap-5 px-5 py-5">
        <div className="flex flex-col gap-1.5">
          <p className="text-sm font-medium">{P.restartHowSighupLabel}</p>
          <p className="text-xs text-muted-foreground">{P.restartHowSighupDesc}</p>
          <div className="flex items-center gap-2 mt-1">
            <code className="flex-1 rounded-md bg-muted px-3 py-2 text-xs text-foreground break-all">{P.restartHowSighupCmd}</code>
            <button type="button" onClick={() => void copy()}
              className="shrink-0 rounded border px-2 py-1 text-xs hover:bg-muted transition-colors">
              {copied ? <Check className="size-3" /> : "Copy"}
            </button>
          </div>
        </div>
        <div className="flex flex-col gap-1.5">
          <p className="text-sm font-medium">{P.restartHowRestartLabel}</p>
          <p className="text-xs text-muted-foreground">{P.restartHowRestartDesc}</p>
        </div>
      </div>
      <div className="flex justify-end border-t px-5 py-3">
        <Button variant="outline" onClick={close}>{P.restartHowClose}</Button>
      </div>
    </dialog>
  );
}

export function PolicyPage({ d }: { d: Dashboard }) {
  const [restartNeeded, setRestartNeeded] = useState(false);
  const [showHowDialog, setShowHowDialog] = useState(false);
  const p = usePolicy(d, true);
  const onSaved = useCallback(() => { setRestartNeeded(true); d.reload(); }, [d]);
  if (p === null) return <p className="text-sm text-muted-foreground">{P.loading}</p>;
  if ("error" in p) return <Note>{P.error}</Note>;
  if (!p.known) return <Note>{P.unknown}</Note>;
  return (
    <div className="flex flex-col gap-4">
      {restartNeeded && d.configEditable && (
        <div className="flex items-center justify-between rounded-md border border-warn/40 bg-warn-bg px-3 py-2 text-warn text-sm">
          <span>{P.restartBanner}</span>
          <button type="button" onClick={() => setShowHowDialog(true)}
            className="ml-4 shrink-0 rounded border border-warn/50 px-2 py-0.5 text-xs hover:bg-warn/10 transition-colors">
            {P.restartHowBtn}
          </button>
        </div>
      )}
      {showHowDialog && <ReloadHowDialog onClose={() => setShowHowDialog(false)} />}
      <View p={p} configEditable={d.configEditable} transport={d.transport} onSaved={onSaved} />
    </div>
  );
}
