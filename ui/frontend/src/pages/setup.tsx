import { useState, useCallback } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { routeHref } from "@/lib/safe-href";
import { cn } from "@/lib/utils";

const LS_KEY = "mcpwarden:setup:steps";

type StepStatus = "pending" | "active" | "done";
type StepsState = [StepStatus, StepStatus, StepStatus, StepStatus];

function loadSteps(): StepsState {
  try {
    const raw = localStorage.getItem(LS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed) && parsed.length === 4) return parsed as StepsState;
    }
  } catch { /* ignore */ }
  return ["active", "pending", "pending", "pending"];
}

function saveSteps(steps: StepsState) {
  try { localStorage.setItem(LS_KEY, JSON.stringify(steps)); } catch { /* ignore */ }
}

function StatusChip({ status }: { status: StepStatus }) {
  if (status === "done") return (
    <span className="rounded-full bg-ok/20 px-2.5 py-0.5 text-[11px] font-semibold text-ok">erledigt</span>
  );
  if (status === "active") return (
    <span className="rounded-full bg-primary/15 px-2.5 py-0.5 text-[11px] font-semibold text-primary">aktiv</span>
  );
  return (
    <span className="rounded-full bg-muted px-2.5 py-0.5 text-[11px] font-semibold text-muted-foreground">ausstehend</span>
  );
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* ignore */ }
  }, [text]);
  return (
    <button
      type="button"
      onClick={() => void copy()}
      className="rounded-md border border-border bg-background px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
    >
      {copied ? de.setupPage.copied : de.setupPage.copyBtn}
    </button>
  );
}

function CodeBlock({ code }: { code: string }) {
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-lg border border-border bg-muted px-4 py-3 font-mono text-sm leading-relaxed">
        <code>{code}</code>
      </pre>
      <div className="absolute right-2 top-2">
        <CopyButton text={code} />
      </div>
    </div>
  );
}

const HOOK_JSON = `{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "mcpwarden-gate hook"
          }
        ]
      }
    ]
  }
}`;

interface StepProps {
  num: string;
  label: string;
  status: StepStatus;
  onMark(s: StepStatus): void;
  children: React.ReactNode;
}

function Step({ num, label, status, onMark, children }: StepProps) {
  return (
    <section
      className={cn(
        "rounded-xl border p-5 transition-colors",
        status === "active" && "border-primary/40 bg-primary/5",
        status === "done" && "border-ok/30 bg-ok/5",
        status === "pending" && "border-border bg-card opacity-70",
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-4">
          <span className="label-caps mt-0.5 shrink-0 text-[22px] font-bold text-muted-foreground/50 tabular-nums leading-none">
            {num}
          </span>
          <div className="flex flex-col gap-3">
            <h2 className="text-base font-semibold">{label}</h2>
            {children}
          </div>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-2">
          <StatusChip status={status} />
          {status !== "done" ? (
            <button
              type="button"
              onClick={() => onMark("done")}
              className="rounded-md border border-border bg-background px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
            >
              Als erledigt markieren
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onMark("pending")}
              className="rounded-md border border-border bg-background px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
            >
              Zurücksetzen
            </button>
          )}
        </div>
      </div>
    </section>
  );
}

export function SetupPage({ d }: { d: Dashboard }) {
  const [steps, setSteps] = useState<StepsState>(loadSteps);
  const [healthResult, setHealthResult] = useState<"idle" | "checking" | "ok" | "error">("idle");

  const mark = useCallback((index: number, status: StepStatus) => {
    setSteps((prev) => {
      const next = [...prev] as StepsState;
      next[index] = status;
      // auto-activate the next step when marking done
      if (status === "done" && index + 1 < 4 && next[index + 1] === "pending") {
        next[index + 1] = "active";
      }
      saveSteps(next);
      return next;
    });
  }, []);

  const checkHealth = useCallback(async () => {
    setHealthResult("checking");
    try {
      const h = await d.transport.health();
      setHealthResult(h ? "ok" : "error");
    } catch {
      setHealthResult("error");
    }
  }, [d.transport]);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold">{de.setupPage.title}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{de.setupPage.lead}</p>
      </div>

      <Step num="01" label={de.setupPage.step1.label} status={steps[0]} onMark={(s) => mark(0, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step1.desc}</p>
        <CodeBlock code="mcpwarden-gate start --policy gateway.toml" />
      </Step>

      <Step num="02" label={de.setupPage.step2.label} status={steps[1]} onMark={(s) => mark(1, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step2.desc}</p>
        <p className="text-xs text-muted-foreground">
          Datei: <code className="font-mono">~/.claude/settings.json</code>
        </p>
        <CodeBlock code={HOOK_JSON} />
      </Step>

      <Step num="03" label={de.setupPage.step3.label} status={steps[2]} onMark={(s) => mark(2, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step3.desc}</p>
        <div className="flex items-center gap-3">
          <button
            type="button"
            disabled={healthResult === "checking"}
            onClick={() => void checkHealth()}
            className="rounded-md border border-border bg-background px-3 py-1.5 text-sm transition-colors hover:bg-accent hover:text-accent-foreground disabled:opacity-50"
          >
            {healthResult === "checking" ? "Prüfe …" : de.setupPage.step3.btnCheck}
          </button>
          {healthResult === "ok" && (
            <span className="text-sm font-medium text-ok">{de.setupPage.step3.ok}</span>
          )}
          {healthResult === "error" && (
            <span className="text-sm font-medium text-bad">{de.setupPage.step3.error}</span>
          )}
        </div>
        <CodeBlock code="mcpwarden-gate status --policy gateway.toml" />
      </Step>

      <Step num="04" label={de.setupPage.step4.label} status={steps[3]} onMark={(s) => mark(3, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step4.done}</p>
        <p>
          <a href={routeHref("overview")} className="text-sm font-medium underline underline-offset-4 hover:text-muted-foreground">
            Zum Dashboard (Übersicht) →
          </a>
        </p>
      </Step>
    </div>
  );
}
