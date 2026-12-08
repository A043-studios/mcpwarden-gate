import { useState, useCallback } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { routeHref } from "@/lib/safe-href";
import { cn } from "@/lib/utils";

const LS_KEY = "mcpwarden:setup:steps";
const N_STEPS = 6;

type StepStatus = "pending" | "active" | "done";
type StepsState = [StepStatus, StepStatus, StepStatus, StepStatus, StepStatus, StepStatus];

function loadSteps(): StepsState {
  try {
    const raw = localStorage.getItem(LS_KEY);
    if (raw) {
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed) && parsed.length === N_STEPS) return parsed as StepsState;
    }
  } catch { /* ignore */ }
  return ["active", "pending", "pending", "pending", "pending", "pending"];
}

function saveSteps(steps: StepsState) {
  try { localStorage.setItem(LS_KEY, JSON.stringify(steps)); } catch { /* ignore */ }
}

function StatusChip({ status }: { status: StepStatus }) {
  if (status === "done") return (
    <span className="rounded-full bg-ok/20 px-2.5 py-0.5 text-[11px] font-semibold text-ok">done</span>
  );
  if (status === "active") return (
    <span className="rounded-full bg-primary/15 px-2.5 py-0.5 text-[11px] font-semibold text-primary">active</span>
  );
  return (
    <span className="rounded-full bg-muted px-2.5 py-0.5 text-[11px] font-semibold text-muted-foreground">pending</span>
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

// Correct Claude Code PreToolUse hook format (B10)
const HOOK_JSON = `{
  "hooks": {
    "PreToolUse": [
      {
        "command": "mcpwarden-gate hook --policy /absolute/path/to/gateway.toml"
      }
    ]
  }
}`;

// Claude Desktop MCP server config for HTTP mode (B2)
const CLAUDE_DESKTOP_HTTP = `{
  "mcpServers": {
    "mcpwarden": {
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer <your-token>"
      }
    }
  }
}`;

// B4: Cloud Auth TOML snippets
const CLOUD_AUTH_AWS = `[gateway]
# ... other settings ...
cloud_auth_provider = "aws"
cloud_auth_aws_region = "eu-west-1"
# Optional: restrict to specific ARN patterns (fnmatch glob)
# cloud_auth_aws_allowed_arns = ["arn:aws:iam::123456789012:role/MyRole"]`;

const CLOUD_AUTH_GCP = `[gateway]
cloud_auth_provider = "gcp"
# audience = gateway URL (must match the "aud" claim in the token)
cloud_auth_gcp_audience = "https://my-gateway.example.com"
# Optional: allow only these service account emails
# cloud_auth_gcp_allowed_emails = ["sa@project.iam.gserviceaccount.com"]`;

const CLOUD_AUTH_AZURE = `[gateway]
cloud_auth_provider = "azure"
cloud_auth_azure_tenant_id = "00000000-1111-2222-3333-444444444444"
cloud_auth_azure_client_id = "app-client-id-5678"
# Optional: allow only these object IDs (oid claim)
# cloud_auth_azure_allowed_oids = ["oid-abc", "oid-xyz"]`;

const CLOUD_AUTH_CLIENT_AWS = `import base64, boto3

sts = boto3.client("sts", region_name="eu-west-1")
url = sts.generate_presigned_url("get_caller_identity", ExpiresIn=60)
token = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
# token als Bearer-Header senden: Authorization: Bearer <token>`;

const CLOUD_AUTH_CLIENT_GCP = `# gcloud CLI (local / Cloud Shell):
TOKEN=$(gcloud auth print-identity-token --audience=https://my-gateway.example.com)
# Authorization: Bearer $TOKEN

# In Python (google-auth):
# from google.oauth2 import id_token
# from google.auth.transport import requests as ga_requests
# token = id_token.fetch_id_token(ga_requests.Request(), audience="https://my-gateway.example.com")`;

const CLOUD_AUTH_CLIENT_AZURE = `# azure-identity (Python):
# from azure.identity import DefaultAzureCredential
# cred = DefaultAzureCredential()
# token = cred.get_token("app-client-id-5678/.default").token
# Authorization: Bearer <token>

# Azure CLI:
# TOKEN=$(az account get-access-token --resource app-client-id-5678 --query accessToken -o tsv)`;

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
              Mark as done
            </button>
          ) : (
            <button
              type="button"
              onClick={() => onMark("pending")}
              className="rounded-md border border-border bg-background px-2.5 py-1 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
            >
              Reset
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
      if (status === "done" && index + 1 < N_STEPS && next[index + 1] === "pending") {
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

      {/* ── Stdio-Modus (Standard) ─────────────────────────────────────── */}
      <Step num="01" label={de.setupPage.step1.label} status={steps[0]} onMark={(s) => mark(0, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step1.desc}</p>
        <CodeBlock code="mcpwarden-gate start --policy gateway.toml" />
      </Step>

      {/* ── B10: Claude Code PreToolUse Hook ──────────────────────────── */}
      <Step num="02" label={de.setupPage.step2.label} status={steps[1]} onMark={(s) => mark(1, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step2.desc}</p>
        <p className="text-xs text-muted-foreground">
          Replace <code className="font-mono">/absolute/path/to/gateway.toml</code> with the actual path.{" "}
          Or run <code className="font-mono">mcpwarden-gate hook --policy … --print-config</code> to print the config.
        </p>
        <p className="text-xs text-muted-foreground">
          File: <code className="font-mono">~/.claude/settings.json</code>
        </p>
        <CodeBlock code={HOOK_JSON} />
        <p className="text-xs text-muted-foreground">
          This routes Bash, Read, Write, Edit and all other Claude Code native tools through the same policy as MCP tools.
        </p>
      </Step>

      {/* ── B2: HTTP-Server-Modus (optional) ──────────────────────────── */}
      <Step num="03" label={de.setupPage.step3.label} status={steps[2]} onMark={(s) => mark(2, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step3.desc}</p>
        <p className="text-xs font-medium text-muted-foreground">1. Start the gateway in HTTP server mode:</p>
        <CodeBlock code="mcpwarden-gate serve --policy gateway.toml --port 8080 --token <your-token>" />
        <p className="text-xs font-medium text-muted-foreground">2. Connect Claude Desktop / Claude Code via URL:</p>
        <CodeBlock code={CLAUDE_DESKTOP_HTTP} />
        <p className="text-xs text-muted-foreground">
          File: <code className="font-mono">~/Library/Application Support/Claude/claude_desktop_config.json</code>
        </p>
        <p className="text-xs text-muted-foreground">
          For JWT validation (B3) instead of a static token: configure <code className="font-mono">oauth_issuer</code> and <code className="font-mono">oauth_jwks_uri</code> in <code className="font-mono">[gateway]</code>.
        </p>
      </Step>

      {/* ── Verbindungstest ───────────────────────────────────────────── */}
      <Step num="04" label={de.setupPage.step4.label} status={steps[3]} onMark={(s) => mark(3, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step4.desc}</p>
        <div className="flex items-center gap-3">
          <button
            type="button"
            disabled={healthResult === "checking"}
            onClick={() => void checkHealth()}
            className="rounded-md border border-border bg-background px-3 py-1.5 text-sm transition-colors hover:bg-accent hover:text-accent-foreground disabled:opacity-50"
          >
            {healthResult === "checking" ? "Checking …" : de.setupPage.step4.btnCheck}
          </button>
          {healthResult === "ok" && (
            <span className="text-sm font-medium text-ok">{de.setupPage.step4.ok}</span>
          )}
          {healthResult === "error" && (
            <span className="text-sm font-medium text-bad">{de.setupPage.step4.error}</span>
          )}
        </div>
        <CodeBlock code="mcpwarden-gate status --policy gateway.toml" />
      </Step>

      {/* ── Fertig ───────────────────────────────────────────────────── */}
      <Step num="05" label={de.setupPage.step5.label} status={steps[4]} onMark={(s) => mark(4, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step5.done}</p>
        <p>
          <a href={routeHref("overview")} className="text-sm font-medium underline underline-offset-4 hover:text-muted-foreground">
            Go to dashboard (Overview) →
          </a>
        </p>
      </Step>

      {/* ── B4: Cloud Auth (optional) ──────────────────────────────────── */}
      <Step num="06" label={de.setupPage.step6.label} status={steps[5]} onMark={(s) => mark(5, s)}>
        <p className="text-sm text-muted-foreground">{de.setupPage.step6.desc}</p>

        <p className="text-xs font-semibold text-muted-foreground mt-1">AWS IAM (STS GetCallerIdentity)</p>

        <p className="text-xs text-muted-foreground">{de.setupPage.step6.awsDesc}</p>
        <CodeBlock code={CLOUD_AUTH_AWS} />
        <p className="text-xs font-medium text-muted-foreground">Generate token on the client side (boto3):</p>
        <CodeBlock code={CLOUD_AUTH_CLIENT_AWS} />

        <p className="text-xs font-semibold text-muted-foreground mt-2">GCP Workload Identity / Service Account</p>
        <p className="text-xs text-muted-foreground">{de.setupPage.step6.gcpDesc}</p>
        <CodeBlock code={CLOUD_AUTH_GCP} />
        <p className="text-xs font-medium text-muted-foreground">Generate token on the client side:</p>
        <CodeBlock code={CLOUD_AUTH_CLIENT_GCP} />

        <p className="text-xs font-semibold text-muted-foreground mt-2">Azure AD / Entra ID</p>
        <p className="text-xs text-muted-foreground">{de.setupPage.step6.azureDesc}</p>
        <CodeBlock code={CLOUD_AUTH_AZURE} />
        <p className="text-xs font-medium text-muted-foreground">Generate token on the client side:</p>
        <CodeBlock code={CLOUD_AUTH_CLIENT_AZURE} />

        <p className="text-xs text-muted-foreground mt-1">{de.setupPage.step6.note}</p>
      </Step>
    </div>
  );
}
