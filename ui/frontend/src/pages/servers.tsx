// MCP-Server page: "Konfiguriert" tab (policy servers as cards) + "Entdecken" tab (curated catalog).
// With --policy the add-dialog can write directly to gateway.toml (config_editable).
import { useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, motion, type Variants } from "motion/react";
import { Check, ChevronDown, Cpu, ExternalLink, FilePlus, Globe, Lock, Package, Pencil, Radio, Save, Server, Shield, Terminal, X } from "lucide-react";
import { de } from "@/i18n/de";
import type { Dashboard } from "@/hooks/use-dashboard";
import { usePolicy } from "@/hooks/use-events";
import { cn } from "@/lib/utils";
import { NetError, type Transport } from "@/lib/api";
import { safeHref } from "@/lib/safe-href";
import type { PolicyServer } from "@/lib/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { PageIntro } from "@/components/bits";

const S = de.serversPage;

// ── Catalog data ─────────────────────────────────────────────────────────────

type TransportType = "stdio" | "http" | "sse";

interface CatalogEntry {
  id: string;
  name: string;
  description: string;
  category: string;
  developer: string;
  homepage: string;
  transport: TransportType;
  command: string;
  tools: string[];
  trust: "internal" | "third_party";
}

const CATALOG: CatalogEntry[] = [
  {
    id: "filesystem",
    name: "Filesystem",
    description: "Reads and writes local files and directories. Useful for file operations, search, and editing.",
    category: "Filesystem",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-filesystem /path/to/directory",
    tools: ["read_file", "write_file", "list_directory", "create_directory", "move_file", "search_files", "get_file_info"],
    trust: "internal",
  },
  {
    id: "github",
    name: "GitHub",
    description: "Access repositories, issues, pull requests and code. Requires GITHUB_PERSONAL_ACCESS_TOKEN.",
    category: "Development",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/github",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-github",
    tools: ["create_or_update_file", "search_repositories", "create_repository", "get_file_contents", "push_files", "create_issue", "create_pull_request", "fork_repository", "create_branch", "list_commits"],
    trust: "third_party",
  },
  {
    id: "gitlab",
    name: "GitLab",
    description: "Repositories, issues and merge requests on GitLab. Requires GITLAB_PERSONAL_ACCESS_TOKEN.",
    category: "Development",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/gitlab",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-gitlab",
    tools: ["create_or_update_file", "search_repositories", "create_repository", "get_file_contents", "push_files", "create_issue", "create_merge_request", "fork_project", "create_branch"],
    trust: "third_party",
  },
  {
    id: "google-drive",
    name: "Google Drive",
    description: "Search, read and upload files in Google Drive. Requires OAuth authentication.",
    category: "Filesystem",
    developer: "Google",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/gdrive",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-gdrive",
    tools: ["search", "read_file", "list_files"],
    trust: "third_party",
  },
  {
    id: "postgres",
    name: "PostgreSQL",
    description: "Reads database schemas and runs SQL queries. Connect via database URL.",
    category: "Database",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/postgres",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-postgres postgresql://localhost/mydb",
    tools: ["query", "list_tables", "describe_table"],
    trust: "internal",
  },
  {
    id: "sqlite",
    name: "SQLite",
    description: "Reads and writes SQLite databases. Business intelligence queries and schema analysis.",
    category: "Database",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/sqlite",
    transport: "stdio",
    command: "uvx mcp-server-sqlite --db-path /path/to/database.db",
    tools: ["read_query", "write_query", "create_table", "list_tables", "describe_table", "append_insight"],
    trust: "internal",
  },
  {
    id: "brave-search",
    name: "Brave Search",
    description: "Web and local search via the Brave Search API. Requires BRAVE_API_KEY.",
    category: "Search",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/brave-search",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-brave-search",
    tools: ["brave_web_search", "brave_local_search"],
    trust: "third_party",
  },
  {
    id: "fetch",
    name: "Fetch",
    description: "Fetches URLs and converts web pages to Markdown. Useful for web research.",
    category: "Search",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/fetch",
    transport: "stdio",
    command: "uvx mcp-server-fetch",
    tools: ["fetch"],
    trust: "third_party",
  },
  {
    id: "slack",
    name: "Slack",
    description: "Reads channels and messages, sends messages. Requires SLACK_BOT_TOKEN.",
    category: "Communication",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/slack",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-slack",
    tools: ["slack_list_channels", "slack_post_message", "slack_reply_to_thread", "slack_add_reaction", "slack_get_channel_history", "slack_get_thread_replies", "slack_search_messages"],
    trust: "third_party",
  },
  {
    id: "google-maps",
    name: "Google Maps",
    description: "Geocoding, routing and local search. Requires GOOGLE_MAPS_API_KEY.",
    category: "Search",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/google-maps",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-google-maps",
    tools: ["maps_geocode", "maps_reverse_geocode", "maps_search_places", "maps_get_place_details", "maps_get_directions", "maps_get_distance_matrix", "maps_get_elevation"],
    trust: "third_party",
  },
  {
    id: "puppeteer",
    name: "Puppeteer",
    description: "Browser automation: open pages, click, take screenshots and run JavaScript.",
    category: "Browser",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/puppeteer",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-puppeteer",
    tools: ["puppeteer_navigate", "puppeteer_screenshot", "puppeteer_click", "puppeteer_fill", "puppeteer_select", "puppeteer_hover", "puppeteer_evaluate"],
    trust: "third_party",
  },
  {
    id: "memory",
    name: "Memory",
    description: "Persistent knowledge graph: store and retrieve entities and relations.",
    category: "AI",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/memory",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-memory",
    tools: ["create_entities", "create_relations", "add_observations", "delete_entities", "delete_observations", "delete_relations", "read_graph", "search_nodes", "open_nodes"],
    trust: "internal",
  },
  {
    id: "sentry",
    name: "Sentry",
    description: "Reads errors and issues from Sentry. Requires SENTRY_AUTH_TOKEN.",
    category: "Development",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/sentry",
    transport: "stdio",
    command: "uvx mcp-server-sentry --auth-token SENTRY_AUTH_TOKEN",
    tools: ["get_sentry_issue"],
    trust: "third_party",
  },
  {
    id: "sequentialthinking",
    name: "Sequential Thinking",
    description: "Structured step-by-step reasoning for complex problems.",
    category: "AI",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/sequentialthinking",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-sequentialthinking",
    tools: ["sequentialthinking"],
    trust: "internal",
  },
  {
    id: "aws-kb",
    name: "AWS KB Retrieval",
    description: "Retrieves data from AWS Bedrock Knowledge Bases. Requires AWS credentials.",
    category: "AI",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/aws-kb-retrieval-server",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-aws-kb-retrieval",
    tools: ["retrieve_from_aws_knowledge_base"],
    trust: "third_party",
  },
  {
    id: "everart",
    name: "EverArt",
    description: "Image generation via the EverArt API. Requires EVERART_API_KEY.",
    category: "AI",
    developer: "Anthropic / MCP",
    homepage: "https://github.com/modelcontextprotocol/servers/tree/main/src/everart",
    transport: "stdio",
    command: "npx -y @modelcontextprotocol/server-everart",
    tools: ["generate_image"],
    trust: "third_party",
  },
];

const CATEGORIES = ["All", ...Array.from(new Set(CATALOG.map((e) => e.category))).sort()];

// ── Helpers ───────────────────────────────────────────────────────────────────

function transportIcon(program: string | undefined) {
  if (!program) return Terminal;
  if (/^https?:/.test(program)) return Globe;
  if (/sse/i.test(program)) return Radio;
  return Terminal;
}

function toml(name: string, trust: string, type: TransportType, cmd: string): string {
  if (!name.trim()) return "# Name eingeben …";
  const safeName = name.trim().replace(/\s+/g, "_").replace(/[^a-z0-9_-]/gi, "");
  if (type === "stdio") {
    const parts = cmd.trim().split(/\s+/).filter(Boolean);
    const arr = parts.map((p) => JSON.stringify(p)).join(", ");
    return [`[servers.${safeName}]`, `command = [${arr}]`, `trust = "${trust}"`].join("\n");
  }
  if (type === "http") return [`[servers.${safeName}]`, `url = ${JSON.stringify(cmd.trim())}`, `trust = "${trust}"`].join("\n");
  return [`[servers.${safeName}]`, `sse_url = ${JSON.stringify(cmd.trim())}`, `trust = "${trust}"`].join("\n");
}

function categoryColor(cat: string) {
  const map: Record<string, string> = {
    Filesystem: "bg-blue-500/15 text-blue-400",
    Development: "bg-purple-500/15 text-purple-400",
    Database: "bg-orange-500/15 text-orange-400",
    Search: "bg-green-500/15 text-green-400",
    Communication: "bg-yellow-500/15 text-yellow-400",
    Browser: "bg-cyan-500/15 text-cyan-400",
    AI: "bg-pink-500/15 text-pink-400",
  };
  return map[cat] ?? "bg-muted text-muted-foreground";
}

function ServerInitial({ name }: { name: string }) {
  const letter = name.charAt(0).toUpperCase();
  return (
    <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-muted text-base font-bold text-muted-foreground">
      {letter}
    </span>
  );
}

// ── OAuth login modal ─────────────────────────────────────────────────────────

function OAuthLoginModal({ serverName, onClose }: { serverName: string; onClose(): void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [copied, setCopied] = useState(false);
  const cmd = S.oauthLoginInstructions(serverName);

  useEffect(() => { dialogRef.current?.showModal(); }, []);
  const close = () => { dialogRef.current?.close(); onClose(); };

  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* clipboard blocked */ }
  }, [cmd]);

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      className="m-auto w-full max-w-md rounded-xl border bg-card p-0 text-card-foreground shadow-2xl backdrop:bg-black/55"
    >
      <div className="flex items-center justify-between border-b px-5 py-4">
        <div className="flex items-center gap-2.5">
          <Lock aria-hidden className="size-5 text-muted-foreground" />
          <h2 className="label-caps text-[15px] font-bold">{S.oauthLoginModalTitle}</h2>
        </div>
        <button type="button" onClick={close} aria-label={S.dlgClose} className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors">
          <X aria-hidden className="size-4" />
        </button>
      </div>
      <div className="flex flex-col gap-4 px-5 py-4">
        <p className="text-sm text-muted-foreground">To authenticate this server, run the following command in your terminal:</p>
        <div className="flex items-center gap-2">
          <code className="flex-1 rounded-md bg-muted px-3 py-2 text-xs text-foreground break-all">{cmd}</code>
          <Button variant="outline" size="sm" onClick={copy} className="shrink-0 h-7 gap-1.5 text-xs">
            <Cpu aria-hidden className="size-3" />
            {copied ? S.oauthLoginModalCopied : S.oauthLoginModalCopy}
          </Button>
        </div>
      </div>
      <div className="flex justify-end gap-2 border-t px-5 py-3">
        <Button variant="outline" onClick={close}>{S.oauthLoginModalClose}</Button>
      </div>
    </dialog>
  );
}

// ── Add / Configure dialog ────────────────────────────────────────────────────

type SaveState = "idle" | "saving" | "saved" | "conflict" | "error";

interface AddDialogProps {
  onClose(): void;
  prefill?: CatalogEntry;
  transport: Transport;
  configEditable: boolean;
  onSaved?(): void;
}

function AddDialog({ onClose, prefill, transport, configEditable, onSaved }: AddDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [name, setName] = useState(prefill?.id ?? "");
  const [type, setType] = useState<TransportType>(prefill?.transport ?? "stdio");
  const [cmd, setCmd] = useState(prefill?.command ?? "");
  const [trust, setTrust] = useState<"internal" | "third_party">(prefill?.trust ?? "third_party");
  const [copied, setCopied] = useState(false);
  const [saveState, setSaveState] = useState<SaveState>("idle");

  useEffect(() => { dialogRef.current?.showModal(); }, []);

  const snippet = toml(name, trust, type, cmd);
  const safeName = name.trim().replace(/\s+/g, "_").replace(/[^a-z0-9_-]/gi, "");

  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* clipboard blocked */ }
  }, [snippet]);

  const save = useCallback(async () => {
    if (saveState === "saving" || !safeName) return;
    setSaveState("saving");
    try {
      if (type === "stdio") {
        const parts = cmd.trim().split(/\s+/).filter(Boolean);
        await transport.addServer(safeName, "stdio", { command: parts }, trust);
      } else if (type === "http") {
        await transport.addServer(safeName, "http", { url: cmd.trim() }, trust);
      } else {
        await transport.addServer(safeName, "sse", { sse_url: cmd.trim() }, trust);
      }
      setSaveState("saved");
      onSaved?.();
    } catch (e) {
      setSaveState(e instanceof NetError && e.status === 409 ? "conflict" : "error");
    }
  }, [safeName, type, cmd, trust, transport, saveState, onSaved]);

  const close = () => { dialogRef.current?.close(); onClose(); };

  const canSave = configEditable && !!safeName && !!cmd.trim();

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      className="m-auto w-full max-w-lg rounded-xl border bg-card p-0 text-card-foreground shadow-2xl backdrop:bg-black/55"
    >
      <div className="flex items-center justify-between border-b px-5 py-4">
        <div className="flex items-center gap-2.5">
          <Server aria-hidden className="size-5 text-muted-foreground" />
          <h2 className="label-caps text-[15px] font-bold">{S.dlgTitle}</h2>
        </div>
        <button type="button" onClick={close} aria-label={S.dlgClose} className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors">
          <X aria-hidden className="size-4" />
        </button>
      </div>

      <div className="flex flex-col gap-4 px-5 py-4">
        <p className="text-sm text-muted-foreground">{S.dlgIntro}</p>

        {prefill ? (
          <div className="flex items-center gap-3 rounded-lg bg-muted px-3 py-2.5">
            <ServerInitial name={prefill.name} />
            <div className="flex-1 min-w-0">
              <p className="text-sm font-semibold">{prefill.name}</p>
              <p className="truncate text-xs text-muted-foreground">{prefill.developer}</p>
            </div>
            <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium", categoryColor(prefill.category))}>
              {prefill.category}
            </span>
          </div>
        ) : null}

        <label className="flex flex-col gap-1.5">
          <span className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgName}</span>
          <input
            type="text"
            value={name}
            onChange={(e) => { setName(e.target.value); setSaveState("idle"); }}
            placeholder={S.dlgNameHint}
            className="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          />
        </label>

        <label className="flex flex-col gap-1.5">
          <span className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgType}</span>
          <div className="relative">
            <select
              value={type}
              onChange={(e) => { setType(e.target.value as TransportType); if (!prefill) setCmd(""); setSaveState("idle"); }}
              className="h-9 w-full appearance-none rounded-md border border-input bg-background pl-3 pr-8 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
            >
              {(["stdio", "http", "sse"] as const).map((t) => (
                <option key={t} value={t}>{S.dlgTypes[t]}</option>
              ))}
            </select>
            <ChevronDown aria-hidden className="pointer-events-none absolute right-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          </div>
        </label>

        <label className="flex flex-col gap-1.5">
          <span className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgCmd}</span>
          <input
            type="text"
            value={cmd}
            onChange={(e) => { setCmd(e.target.value); setSaveState("idle"); }}
            placeholder={S.dlgCmdHint[type]}
            className="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          />
        </label>

        <fieldset className="flex flex-col gap-1.5">
          <legend className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgTrust}</legend>
          <div className="flex flex-col gap-1.5 pt-0.5">
            {(["third_party", "internal"] as const).map((t) => (
              <label key={t} className="flex cursor-pointer items-center gap-2 text-sm">
                <input type="radio" name="trust" value={t} checked={trust === t} onChange={() => setTrust(t)} className="accent-primary" />
                {t === "internal" ? S.dlgTrustInternal : S.dlgTrustThird}
              </label>
            ))}
          </div>
        </fieldset>

        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between">
            <span className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgToml}</span>
            <Button variant="outline" size="sm" onClick={copy} className="h-7 gap-1.5 text-xs">
              <Cpu aria-hidden className="size-3" />
              {copied ? S.dlgCopied : S.dlgCopy}
            </Button>
          </div>
          <pre className="overflow-x-auto rounded-md bg-muted px-3 py-2.5 text-xs leading-relaxed text-foreground">{snippet}</pre>
        </div>

        {(saveState === "conflict" || saveState === "error") && (
          <p className="rounded-md bg-bad/10 px-3 py-2 text-xs text-bad">
            {saveState === "conflict" ? S.dlgSaveExists : S.dlgSaveError}
          </p>
        )}
        {saveState === "saved" && (
          <div className="flex flex-col gap-1">
            <p className="rounded-md bg-ok/10 px-3 py-2 text-xs text-ok">{S.dlgSaved}</p>
            <p className="rounded-md bg-warn-bg px-3 py-2 text-xs text-warn">{S.dlgSavedReview}</p>
          </div>
        )}
        {saveState === "idle" && (
          <p className="rounded-md bg-warn-bg px-3 py-2 text-xs text-warn">
            {configEditable ? S.dlgNoteEditable : S.dlgNote}
          </p>
        )}
      </div>

      <div className="flex justify-end gap-2 border-t px-5 py-3">
        <Button variant="outline" onClick={close}>{S.dlgClose}</Button>
        {configEditable ? (
          <Button onClick={save} disabled={!canSave || saveState === "saving" || saveState === "saved"}>
            <Save aria-hidden />
            {saveState === "saving" ? S.dlgSaving : S.dlgSave}
          </Button>
        ) : (
          <Button onClick={copy}>
            <FilePlus aria-hidden />
            {copied ? S.dlgCopied : S.dlgCopy}
          </Button>
        )}
      </div>
    </dialog>
  );
}

// ── Edit server dialog ────────────────────────────────────────────────────────

interface EditDialogProps {
  server: PolicyServer;
  onClose(): void;
  transport: Transport;
  onSaved?(): void;
}

function EditDialog({ server, onClose, transport: api, onSaved }: EditDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const initialTransport: TransportType =
    server.start.length === 1 && /^https?:\/\//.test(server.start[0] ?? "") ? "http" : "stdio";
  const initialCmd =
    initialTransport === "stdio" ? server.start.join(" ") : server.start[0] ?? "";
  const [type, setType] = useState<TransportType>(initialTransport);
  const [cmd, setCmd] = useState(initialTransport === "stdio" ? server.start.join(" ") : initialCmd);
  const [trust, setTrust] = useState<"internal" | "third_party">(
    (server.trust === "internal" || server.trust === "third_party") ? server.trust : "third_party"
  );
  const [saveState, setSaveState] = useState<SaveState>("idle");

  useEffect(() => { dialogRef.current?.showModal(); }, []);

  const save = useCallback(async () => {
    if (saveState === "saving" || !cmd.trim()) return;
    setSaveState("saving");
    try {
      if (type === "stdio") {
        const parts = cmd.trim().split(/\s+/).filter(Boolean);
        await api.updateServer(server.name, "stdio", { command: parts }, trust);
      } else if (type === "http") {
        await api.updateServer(server.name, "http", { url: cmd.trim() }, trust);
      } else {
        await api.updateServer(server.name, "sse", { sse_url: cmd.trim() }, trust);
      }
      setSaveState("saved");
      onSaved?.();
    } catch (e) {
      setSaveState(e instanceof NetError && e.status === 404 ? "error" : "error");
    }
  }, [server.name, type, cmd, trust, api, saveState, onSaved]);

  const close = () => { dialogRef.current?.close(); onClose(); };
  const canSave = !!cmd.trim();

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      className="m-auto w-full max-w-lg rounded-xl border bg-card p-0 text-card-foreground shadow-2xl backdrop:bg-black/55"
    >
      <div className="flex items-center justify-between border-b px-5 py-4">
        <div className="flex items-center gap-2.5">
          <Pencil aria-hidden className="size-5 text-muted-foreground" />
          <h2 className="label-caps text-[15px] font-bold">{S.editDlgTitle}: <span className="font-mono">{server.name}</span></h2>
        </div>
        <button type="button" onClick={close} aria-label={S.dlgClose} className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors">
          <X aria-hidden className="size-4" />
        </button>
      </div>

      <div className="flex flex-col gap-4 px-5 py-4">
        <label className="flex flex-col gap-1.5">
          <span className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgType}</span>
          <div className="relative">
            <select
              value={type}
              onChange={(e) => { setType(e.target.value as TransportType); setSaveState("idle"); }}
              className="h-9 w-full appearance-none rounded-md border border-input bg-background pl-3 pr-8 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
            >
              {(["stdio", "http", "sse"] as const).map((t) => (
                <option key={t} value={t}>{S.dlgTypes[t]}</option>
              ))}
            </select>
            <ChevronDown aria-hidden className="pointer-events-none absolute right-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
          </div>
        </label>

        <label className="flex flex-col gap-1.5">
          <span className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgCmd}</span>
          <input
            type="text"
            value={cmd}
            onChange={(e) => { setCmd(e.target.value); setSaveState("idle"); }}
            placeholder={S.dlgCmdHint[type]}
            className="h-9 rounded-md border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
          />
        </label>

        <fieldset className="flex flex-col gap-1.5">
          <legend className="label-caps text-[12px] font-medium text-muted-foreground">{S.dlgTrust}</legend>
          <div className="flex flex-col gap-1.5 pt-0.5">
            {(["third_party", "internal"] as const).map((t) => (
              <label key={t} className="flex cursor-pointer items-center gap-2 text-sm">
                <input type="radio" name="trust-edit" value={t} checked={trust === t} onChange={() => setTrust(t)} className="accent-primary" />
                {t === "internal" ? S.dlgTrustInternal : S.dlgTrustThird}
              </label>
            ))}
          </div>
        </fieldset>

        {saveState === "error" && (
          <p className="rounded-md bg-bad/10 px-3 py-2 text-xs text-bad">{S.dlgSaveError}</p>
        )}
        {saveState === "saved" && (
          <div className="flex flex-col gap-1">
            <p className="rounded-md bg-ok/10 px-3 py-2 text-xs text-ok">{S.editSaved}</p>
            <p className="rounded-md bg-warn-bg px-3 py-2 text-xs text-warn">{S.dlgSavedReview}</p>
          </div>
        )}
      </div>

      <div className="flex justify-end gap-2 border-t px-5 py-3">
        <Button variant="outline" onClick={close}>{S.dlgClose}</Button>
        <Button onClick={save} disabled={!canSave || saveState === "saving" || saveState === "saved"}>
          <Save aria-hidden />
          {saveState === "saving" ? S.dlgSaving : S.dlgSave}
        </Button>
      </div>
    </dialog>
  );
}

// ── Catalog detail dialog ─────────────────────────────────────────────────────

function CatalogDetailDialog({ entry, onClose, onConfigure }: { entry: CatalogEntry; onClose(): void; onConfigure(e: CatalogEntry): void }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  useEffect(() => { dialogRef.current?.showModal(); }, []);
  const close = () => { dialogRef.current?.close(); onClose(); };

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      className="m-auto w-full max-w-2xl rounded-xl border bg-card p-0 text-card-foreground shadow-2xl backdrop:bg-black/55"
    >
      <div className="flex items-center justify-between border-b px-6 py-4">
        <div className="flex items-center gap-3">
          <ServerInitial name={entry.name} />
          <div>
            <h2 className="text-base font-bold leading-tight">{entry.name}</h2>
            <p className="text-xs text-muted-foreground">{entry.developer}</p>
          </div>
        </div>
        <button type="button" onClick={close} aria-label={S.dlgClose} className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-accent-foreground transition-colors">
          <X aria-hidden className="size-4" />
        </button>
      </div>

      <div className="flex flex-col gap-5 overflow-y-auto px-6 py-5" style={{ maxHeight: "70vh" }}>
        <p className="text-sm text-muted-foreground leading-relaxed">{entry.description}</p>

        {/* Meta grid */}
        <div className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm">
          <div>
            <p className="label-caps text-[11px] text-muted-foreground">{S.catalogDeveloper}</p>
            <p className="mt-0.5 font-medium">{entry.developer}</p>
          </div>
          <div>
            <p className="label-caps text-[11px] text-muted-foreground">{S.catalogCategory}</p>
            <span className={cn("mt-0.5 inline-block rounded-full px-2 py-0.5 text-[11px] font-medium", categoryColor(entry.category))}>{entry.category}</span>
          </div>
          <div>
            <p className="label-caps text-[11px] text-muted-foreground">Transport</p>
            <p className="mt-0.5 font-mono text-xs">{entry.transport}</p>
          </div>
          <div>
            <p className="label-caps text-[11px] text-muted-foreground">{S.catalogHomepage}</p>
            <a href={safeHref(entry.homepage)} rel="noopener noreferrer" target="_blank" className="mt-0.5 inline-flex items-center gap-1 text-xs text-primary underline underline-offset-2 hover:opacity-80">
              GitHub <ExternalLink aria-hidden className="size-3" />
            </a>
          </div>
        </div>

        {/* Tools */}
        <div>
          <p className="label-caps mb-2 text-[11px] text-muted-foreground">{S.catalogTools} ({entry.tools.length})</p>
          <div className="flex flex-wrap gap-1.5">
            {entry.tools.map((t) => (
              <span key={t} className="rounded-md bg-muted px-2 py-0.5 font-mono text-[11px] text-muted-foreground">{t}</span>
            ))}
          </div>
        </div>

        {/* Command */}
        <div>
          <p className="label-caps mb-2 text-[11px] text-muted-foreground">{S.catalogUrl}</p>
          <code className="block rounded-md bg-muted px-3 py-2 text-xs text-foreground break-all">{entry.command}</code>
        </div>
      </div>

      <div className="flex justify-end gap-2 border-t px-6 py-3">
        <Button variant="outline" onClick={close}>{S.dlgClose}</Button>
        <Button onClick={() => { close(); onConfigure(entry); }}>
          <Server aria-hidden />
          {S.catalogAdd}
        </Button>
      </div>
    </dialog>
  );
}

// ── Configured server card ────────────────────────────────────────────────────

const cardVariant: Variants = {
  hidden: { opacity: 0, y: 14 },
  visible: (i: number) => ({
    opacity: 1, y: 0,
    transition: { duration: 0.28, delay: i * 0.06, ease: "easeOut" },
  }),
};

function ServerCard({ server, index, transport, configEditable, onEdited }: {
  server: PolicyServer;
  index: number;
  transport: Transport;
  configEditable: boolean;
  onEdited?(): void;
}) {
  const Icon = transportIcon(server.program);
  const trust = S.trust[server.trust] ?? server.trust;
  const toolCount = server.tools.length;
  const cmd = server.start.join(" ");
  const hasOAuth = !!server.oauth_client_id;
  const isSandboxed = server.sandbox && server.sandbox !== "none";
  const [loginModal, setLoginModal] = useState(false);
  const [editModal, setEditModal] = useState(false);

  return (
    <motion.div custom={index} variants={cardVariant} initial="hidden" animate="visible">
      <Card className="group flex h-full flex-col gap-0 overflow-hidden p-0 hover:-translate-y-1 hover:shadow-lg">
        <div className={`h-1 w-full ${server.trust === "internal" ? "bg-ok" : "bg-warn"}`} />
        <div className="flex flex-1 flex-col gap-3 p-5">
          <div className="flex items-start justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground group-hover:bg-accent group-hover:text-accent-foreground transition-colors duration-200">
                <Icon aria-hidden className="size-4" />
              </span>
              <div>
                <p className="font-bold leading-tight">{server.name}</p>
                <p className="text-xs text-muted-foreground">{server.program || "stdio"}</p>
              </div>
            </div>
            <div className="flex items-center gap-1.5">
              <Badge variant={server.trust === "internal" ? "ok" : "warn"} className="shrink-0 mt-0.5">{trust}</Badge>
              {configEditable && (
                <button
                  type="button"
                  onClick={() => setEditModal(true)}
                  aria-label="Edit server"
                  className="mt-0.5 rounded-md p-1 text-muted-foreground opacity-0 group-hover:opacity-100 hover:bg-accent hover:text-accent-foreground transition-all duration-150"
                >
                  <Pencil aria-hidden className="size-3.5" />
                </button>
              )}
            </div>
          </div>
          {cmd ? (
            <code className="block truncate rounded-md bg-muted px-2 py-1.5 text-xs text-muted-foreground" title={cmd}>{cmd}</code>
          ) : null}
          {(hasOAuth || isSandboxed) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {hasOAuth && (
                <button
                  type="button"
                  onClick={() => setLoginModal(true)}
                  className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-medium transition-colors ${
                    server.oauth_logged_in
                      ? "bg-ok/15 text-ok hover:bg-ok/25"
                      : "bg-amber-500/15 text-amber-500 hover:bg-amber-500/25"
                  }`}
                >
                  <Lock aria-hidden className="size-3" />
                  {S.oauthBadge}
                  <span className="ml-0.5 opacity-80">·</span>
                  <span>{server.oauth_logged_in ? S.oauthConnected : S.oauthLoginRequired}</span>
                </button>
              )}
              {isSandboxed && (
                <span className="inline-flex items-center gap-1 rounded-full bg-blue-500/15 px-2 py-0.5 text-[11px] font-medium text-blue-400">
                  <Shield aria-hidden className="size-3" />
                  {S.sandboxBadge}
                </span>
              )}
            </div>
          )}
          <div className="mt-auto flex items-center gap-1.5 pt-1 text-xs text-muted-foreground">
            <Package aria-hidden className="size-3.5" />
            {toolCount > 0 ? S.tools(toolCount) : S.toolsNone}
          </div>
        </div>
      </Card>
      {loginModal && <OAuthLoginModal serverName={server.name} onClose={() => setLoginModal(false)} />}
      {editModal && <EditDialog server={server} onClose={() => setEditModal(false)} transport={transport} onSaved={onEdited} />}
    </motion.div>
  );
}

// ── Catalog card (Entdecken tab) ──────────────────────────────────────────────

function CatalogCard({ entry, index, onDetail }: { entry: CatalogEntry; index: number; onDetail(e: CatalogEntry): void }) {
  return (
    <motion.div
      custom={index}
      variants={cardVariant}
      initial="hidden"
      animate="visible"
    >
      <button
        type="button"
        onClick={() => onDetail(entry)}
        className="group w-full text-left"
      >
        <Card className="flex h-full flex-col gap-0 p-0 overflow-hidden transition-all duration-200 hover:-translate-y-0.5 hover:shadow-lg cursor-pointer">
          <div className="flex flex-1 flex-col gap-3 p-4">
            <div className="flex items-start gap-3">
              <ServerInitial name={entry.name} />
              <div className="flex-1 min-w-0">
                <p className="font-semibold leading-tight truncate">{entry.name}</p>
                <p className="text-xs text-muted-foreground truncate">{entry.developer}</p>
              </div>
              <span className="flex size-7 shrink-0 items-center justify-center rounded-full border border-border bg-muted text-muted-foreground group-hover:border-primary group-hover:bg-primary group-hover:text-primary-foreground transition-all duration-150">
                <span aria-hidden className="text-sm font-bold leading-none">+</span>
              </span>
            </div>

            <p className="line-clamp-2 text-xs text-muted-foreground leading-relaxed">{entry.description}</p>

            <div className="mt-auto flex items-center justify-between gap-2">
              <span className={cn("rounded-full px-2 py-0.5 text-[11px] font-medium", categoryColor(entry.category))}>
                {entry.category}
              </span>
              <span className="flex items-center gap-1 text-xs text-muted-foreground">
                <Package aria-hidden className="size-3" />
                {entry.tools.length} Tools
              </span>
            </div>
          </div>
        </Card>
      </button>
    </motion.div>
  );
}

// ── Tab switcher ──────────────────────────────────────────────────────────────

type Tab = "configured" | "discover";

function TabBar({ tab, onChange, configuredCount }: { tab: Tab; onChange(t: Tab): void; configuredCount: number }) {
  return (
    <div className="flex gap-1 rounded-lg border bg-muted p-1" role="tablist">
      {(["configured", "discover"] as Tab[]).map((t) => (
        <button
          key={t}
          type="button"
          role="tab"
          aria-selected={tab === t}
          onClick={() => onChange(t)}
          className={cn(
            "label-caps relative flex-1 rounded-md px-4 py-1.5 text-[13px] transition-all duration-150",
            tab === t
              ? "bg-background text-foreground shadow-sm"
              : "text-muted-foreground hover:text-foreground",
          )}
        >
          {t === "configured" ? S.tabConfigured : S.tabDiscover}
          {t === "configured" && configuredCount > 0 ? (
            <span className="ml-1.5 rounded-full bg-primary px-1.5 text-[11px] text-primary-foreground tabular-nums">{configuredCount}</span>
          ) : null}
        </button>
      ))}
    </div>
  );
}

// ── Category filter ───────────────────────────────────────────────────────────

function CategoryFilter({ active, onChange }: { active: string; onChange(c: string): void }) {
  return (
    <div className="flex gap-1.5 overflow-x-auto pb-1" role="group" aria-label="Category">
      {CATEGORIES.map((c) => (
        <button
          key={c}
          type="button"
          onClick={() => onChange(c)}
          className={cn(
            "label-caps shrink-0 rounded-full px-3 py-1 text-[12px] transition-all duration-150",
            active === c
              ? "bg-primary text-primary-foreground shadow-sm"
              : "border border-border bg-muted text-muted-foreground hover:bg-accent hover:text-accent-foreground",
          )}
        >
          {c}
        </button>
      ))}
    </div>
  );
}

// ── Page ──────────────────────────────────────────────────────────────────────

export function ServersPage({ d }: { d: Dashboard }) {
  const policy = usePolicy(d, true);
  const [tab, setTab] = useState<Tab>("configured");
  const [category, setCategory] = useState("All");
  const [addEntry, setAddEntry] = useState<CatalogEntry | null | "manual">(null);
  const [detailEntry, setDetailEntry] = useState<CatalogEntry | null>(null);

  if (policy === null) return <p className="text-sm text-muted-foreground">{de.policyPage.loading}</p>;
  if ("error" in policy) return <p className="text-sm text-bad">{de.policyPage.error}</p>;

  const servers: PolicyServer[] = policy.known ? policy.servers : [];
  const configuredIds = new Set(servers.map((s) => s.name));

  const filtered = category === "All" ? CATALOG : CATALOG.filter((e) => e.category === category);

  return (
    <div className="flex flex-col gap-5">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <PageIntro>{tab === "configured" ? S.intro : S.discoverIntro}</PageIntro>
        <Button onClick={() => setAddEntry("manual")} className="shrink-0">
          <Server aria-hidden />
          {S.add}
        </Button>
      </div>

      {/* Tabs */}
      <TabBar tab={tab} onChange={setTab} configuredCount={servers.length} />

      {/* ── Configured tab ── */}
      {tab === "configured" && (
        <AnimatePresence mode="wait">
          <motion.div
            key="configured"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
          >
            {!("known" in policy && policy.known) || servers.length === 0 ? (
              <div className="rounded-xl border border-dashed px-5 py-10 text-center">
                <Server aria-hidden className="mx-auto mb-3 size-8 text-muted-foreground/40" />
                <p className="text-sm text-muted-foreground">
                  {!("known" in policy && policy.known) ? S.noPolicy : S.noServers}
                </p>
                <div className="mt-4 flex justify-center gap-2">
                  <Button variant="outline" size="sm" onClick={() => setAddEntry("manual")}>{S.add}</Button>
                  <Button variant="outline" size="sm" onClick={() => setTab("discover")}>{S.tabDiscover} →</Button>
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
                {servers.map((srv, i) => (
                  <ServerCard key={`${i}:${srv.name}`} server={srv} index={i} transport={d.transport} configEditable={d.configEditable} onEdited={d.reload} />
                ))}
              </div>
            )}
          </motion.div>
        </AnimatePresence>
      )}

      {/* ── Discover tab ── */}
      {tab === "discover" && (
        <AnimatePresence mode="wait">
          <motion.div
            key="discover"
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            className="flex flex-col gap-4"
          >
            <CategoryFilter active={category} onChange={setCategory} />
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
              {filtered.map((entry, i) => (
                <div key={entry.id} className="relative">
                  <CatalogCard entry={entry} index={i} onDetail={setDetailEntry} />
                  {configuredIds.has(entry.id) && (
                    <span className="absolute right-3 top-3 flex items-center gap-1 rounded-full bg-ok/15 px-2 py-0.5 text-[11px] font-medium text-ok">
                      <Check aria-hidden className="size-3" /> configured
                    </span>
                  )}
                </div>
              ))}
            </div>
          </motion.div>
        </AnimatePresence>
      )}

      {/* Detail dialog */}
      {detailEntry && (
        <CatalogDetailDialog
          entry={detailEntry}
          onClose={() => setDetailEntry(null)}
          onConfigure={(e) => { setDetailEntry(null); setAddEntry(e); }}
        />
      )}

      {/* Add / configure dialog */}
      {addEntry !== null && (
        <AddDialog
          onClose={() => setAddEntry(null)}
          prefill={addEntry === "manual" ? undefined : addEntry}
          transport={d.transport}
          configEditable={d.configEditable}
          onSaved={d.reload}
        />
      )}
    </div>
  );
}
