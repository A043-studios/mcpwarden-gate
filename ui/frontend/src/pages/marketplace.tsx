import { useState, useCallback } from "react";
import { Database, HardDrive, Map, MessageSquare, MonitorPlay, Search, Server } from "lucide-react";
import { de } from "@/i18n/de";
import { cn } from "@/lib/utils";

type Risk = "low" | "medium" | "high";
type Category = "storage" | "database" | "search" | "communication" | "browser" | "mapping";

interface MarketplaceEntry {
  name: string;
  package: string;
  version: string;
  toolCount: number;
  risk: Risk;
  category: Category;
  lockJson: string;
  gatewaySnippet: string;
}

const ENTRIES: MarketplaceEntry[] = [
  {
    name: "filesystem",
    package: "@modelcontextprotocol/server-filesystem",
    version: "2.0.2",
    toolCount: 7,
    risk: "medium",
    category: "storage",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        filesystem: {
          command: ["npx", "-y", "@modelcontextprotocol/server-filesystem@2.0.2"],
          tools: ["read_file", "write_file", "list_directory", "create_directory", "move_file", "search_files", "get_file_info"],
          hash: "sha256:e890470604ef4b17208b4e1d8e3aded38d186c9037195c50bf32def870da8d2b",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.filesystem]
command = ["npx", "-y", "@modelcontextprotocol/server-filesystem@2.0.2", "/your/allowed/path"]
trust = "internal"

[servers.filesystem.tools.read_file]
effect = "none"

[servers.filesystem.tools.write_file]
effect = "state"

[servers.filesystem.tools.list_directory]
effect = "none"

[servers.filesystem.tools.create_directory]
effect = "state"

[servers.filesystem.tools.move_file]
effect = "state"

[servers.filesystem.tools.search_files]
effect = "none"

[servers.filesystem.tools.get_file_info]
effect = "none"`,
  },
  {
    name: "github",
    package: "@modelcontextprotocol/server-github",
    version: "2.0.0",
    toolCount: 9,
    risk: "high",
    category: "storage",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        github: {
          command: ["npx", "-y", "@modelcontextprotocol/server-github@2.0.0"],
          tools: ["create_or_update_file", "search_repositories", "get_file_contents", "push_files", "create_issue", "create_pull_request", "list_commits", "list_issues", "fork_repository"],
          hash: "sha256:a19a5100dccfa551e66375c9fe1870480db217345639f4664c5ca8c4967c5d63",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.github]
command = ["npx", "-y", "@modelcontextprotocol/server-github@2.0.0"]
trust = "third_party"
env = { GITHUB_TOKEN = "ghp_REPLACE_ME" }

[servers.github.tools.create_or_update_file]
effect = "state"

[servers.github.tools.push_files]
effect = "state"

[servers.github.tools.create_issue]
effect = "communication"

[servers.github.tools.create_pull_request]
effect = "state"

[servers.github.tools.fork_repository]
effect = "state"`,
  },
  {
    name: "postgres",
    package: "@modelcontextprotocol/server-postgres",
    version: "2.0.1",
    toolCount: 1,
    risk: "high",
    category: "database",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        postgres: {
          command: ["npx", "-y", "@modelcontextprotocol/server-postgres@2.0.1"],
          tools: ["query"],
          hash: "sha256:505ff151e09e4abb25a421353c03fa0ef8e108fe7a78caf71f38dc6f337814a0",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.postgres]
command = ["npx", "-y", "@modelcontextprotocol/server-postgres@2.0.1", "postgresql://user:pass@localhost/dbname"]
trust = "internal"

[servers.postgres.tools.query]
effect = "none"
labels = ["D"]`,
  },
  {
    name: "sqlite",
    package: "@modelcontextprotocol/server-sqlite",
    version: "0.6.2",
    toolCount: 6,
    risk: "medium",
    category: "database",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        sqlite: {
          command: ["npx", "-y", "@modelcontextprotocol/server-sqlite@0.6.2"],
          tools: ["read_query", "write_query", "create_table", "list_tables", "describe_table", "append_insight"],
          hash: "sha256:5f9ba802d7f196ba75bd07f80924080d37e149a56b3489fa61001f30f771d997",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.sqlite]
command = ["npx", "-y", "@modelcontextprotocol/server-sqlite@0.6.2", "/path/to/database.db"]
trust = "internal"

[servers.sqlite.tools.read_query]
effect = "none"
labels = ["D"]

[servers.sqlite.tools.write_query]
effect = "state"

[servers.sqlite.tools.create_table]
effect = "state"

[servers.sqlite.tools.list_tables]
effect = "none"

[servers.sqlite.tools.describe_table]
effect = "none"

[servers.sqlite.tools.append_insight]
effect = "state"`,
  },
  {
    name: "brave-search",
    package: "@modelcontextprotocol/server-brave-search",
    version: "0.6.2",
    toolCount: 2,
    risk: "low",
    category: "search",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        "brave-search": {
          command: ["npx", "-y", "@modelcontextprotocol/server-brave-search@0.6.2"],
          tools: ["brave_web_search", "brave_local_search"],
          hash: "sha256:8f6b312c87b58181a686dd6fe453246b153a103a6d89f5463caefd94b129a793",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.brave-search]
command = ["npx", "-y", "@modelcontextprotocol/server-brave-search@0.6.2"]
trust = "third_party"
env = { BRAVE_API_KEY = "BSA_REPLACE_ME" }

[servers.brave-search.tools.brave_web_search]
effect = "none"
labels = ["U"]

[servers.brave-search.tools.brave_local_search]
effect = "none"
labels = ["U"]`,
  },
  {
    name: "fetch",
    package: "@modelcontextprotocol/server-fetch",
    version: "2.0.0",
    toolCount: 1,
    risk: "medium",
    category: "search",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        fetch: {
          command: ["npx", "-y", "@modelcontextprotocol/server-fetch@2.0.0"],
          tools: ["fetch"],
          hash: "sha256:d03563781d550af19a99d93038a3e55862f22b5f82c248b50b7e74ba5d0301f8",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.fetch]
command = ["npx", "-y", "@modelcontextprotocol/server-fetch@2.0.0"]
trust = "third_party"

[servers.fetch.tools.fetch]
effect = "none"
labels = ["U"]`,
  },
  {
    name: "memory",
    package: "@modelcontextprotocol/server-memory",
    version: "2.0.1",
    toolCount: 9,
    risk: "low",
    category: "storage",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        memory: {
          command: ["npx", "-y", "@modelcontextprotocol/server-memory@2.0.1"],
          tools: ["create_entities", "create_relations", "add_observations", "delete_entities", "delete_observations", "delete_relations", "read_graph", "search_nodes", "open_nodes"],
          hash: "sha256:3d7d270192b13b2212442e53a958fa6e4405ea95a57e20153cdf8fa275542477",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.memory]
command = ["npx", "-y", "@modelcontextprotocol/server-memory@2.0.1"]
trust = "internal"

[servers.memory.tools.create_entities]
effect = "state"

[servers.memory.tools.create_relations]
effect = "state"

[servers.memory.tools.add_observations]
effect = "state"

[servers.memory.tools.delete_entities]
effect = "destructive"

[servers.memory.tools.delete_observations]
effect = "destructive"

[servers.memory.tools.delete_relations]
effect = "destructive"

[servers.memory.tools.read_graph]
effect = "none"

[servers.memory.tools.search_nodes]
effect = "none"

[servers.memory.tools.open_nodes]
effect = "none"`,
  },
  {
    name: "puppeteer",
    package: "@modelcontextprotocol/server-puppeteer",
    version: "0.6.4",
    toolCount: 7,
    risk: "high",
    category: "browser",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        puppeteer: {
          command: ["npx", "-y", "@modelcontextprotocol/server-puppeteer@0.6.4"],
          tools: ["puppeteer_navigate", "puppeteer_screenshot", "puppeteer_click", "puppeteer_fill", "puppeteer_select", "puppeteer_hover", "puppeteer_evaluate"],
          hash: "sha256:9ac70287fa3ab8181228b71c8d8703021a396ad6f1acedfd079f359a8dc60d64",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.puppeteer]
command = ["npx", "-y", "@modelcontextprotocol/server-puppeteer@0.6.4"]
trust = "third_party"

[servers.puppeteer.tools.puppeteer_navigate]
effect = "none"
labels = ["U"]

[servers.puppeteer.tools.puppeteer_screenshot]
effect = "none"

[servers.puppeteer.tools.puppeteer_click]
effect = "state"
labels = ["U"]

[servers.puppeteer.tools.puppeteer_fill]
effect = "state"
labels = ["U"]

[servers.puppeteer.tools.puppeteer_select]
effect = "state"
labels = ["U"]

[servers.puppeteer.tools.puppeteer_hover]
effect = "none"
labels = ["U"]

[servers.puppeteer.tools.puppeteer_evaluate]
effect = "state"
labels = ["U"]`,
  },
  {
    name: "slack",
    package: "@modelcontextprotocol/server-slack",
    version: "2.0.1",
    toolCount: 8,
    risk: "high",
    category: "communication",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        slack: {
          command: ["npx", "-y", "@modelcontextprotocol/server-slack@2.0.1"],
          tools: ["slack_list_channels", "slack_post_message", "slack_reply_to_thread", "slack_add_reaction", "slack_get_channel_history", "slack_get_thread_replies", "slack_get_users", "slack_get_user_profile"],
          hash: "sha256:25ca173466d8f5e0533105c6ad2513a1843f09aa3ba0b071e8f56bcba7c5d809",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.slack]
command = ["npx", "-y", "@modelcontextprotocol/server-slack@2.0.1"]
trust = "third_party"
env = { SLACK_BOT_TOKEN = "xoxb-REPLACE_ME", SLACK_TEAM_ID = "REPLACE_ME" }

[servers.slack.tools.slack_post_message]
effect = "communication"

[servers.slack.tools.slack_reply_to_thread]
effect = "communication"

[servers.slack.tools.slack_add_reaction]
effect = "communication"

[servers.slack.tools.slack_get_channel_history]
effect = "none"
labels = ["U", "D"]

[servers.slack.tools.slack_get_thread_replies]
effect = "none"
labels = ["U", "D"]

[servers.slack.tools.slack_get_user_profile]
effect = "none"
labels = ["D"]`,
  },
  {
    name: "google-maps",
    package: "@modelcontextprotocol/server-google-maps",
    version: "2.0.1",
    toolCount: 7,
    risk: "low",
    category: "mapping",
    lockJson: JSON.stringify({
      version: 1,
      servers: {
        "google-maps": {
          command: ["npx", "-y", "@modelcontextprotocol/server-google-maps@2.0.1"],
          tools: ["maps_geocode", "maps_reverse_geocode", "maps_search_places", "maps_place_details", "maps_distance_matrix", "maps_elevation", "maps_directions"],
          hash: "sha256:bd4a6f61c6f41511851a2ac35293537c77829aad48d942fff1449f93e9f90833",
        },
      },
    }, null, 2),
    gatewaySnippet: `[servers.google-maps]
command = ["npx", "-y", "@modelcontextprotocol/server-google-maps@2.0.1"]
trust = "third_party"
env = { GOOGLE_MAPS_API_KEY = "REPLACE_ME" }

[servers.google-maps.tools.maps_geocode]
effect = "none"

[servers.google-maps.tools.maps_reverse_geocode]
effect = "none"

[servers.google-maps.tools.maps_search_places]
effect = "none"
labels = ["U"]

[servers.google-maps.tools.maps_place_details]
effect = "none"

[servers.google-maps.tools.maps_distance_matrix]
effect = "none"

[servers.google-maps.tools.maps_elevation]
effect = "none"

[servers.google-maps.tools.maps_directions]
effect = "none"`,
  },
];

const CATEGORY_ICONS: Record<Category, typeof Server> = {
  storage: HardDrive,
  database: Database,
  search: Search,
  communication: MessageSquare,
  browser: MonitorPlay,
  mapping: Map,
};

const RISK_BADGE: Record<Risk, { className: string }> = {
  low: { className: "bg-ok/20 text-ok border border-ok/30" },
  medium: { className: "bg-warn/20 text-warn border border-warn/30" },
  high: { className: "bg-bad/20 text-bad border border-bad/30" },
};

function useCopy(text: string) {
  const [copied, setCopied] = useState(false);
  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch { /* ignore */ }
  }, [text]);
  return { copy, copied };
}

function ServerCard({ entry }: { entry: MarketplaceEntry }) {
  const Icon = CATEGORY_ICONS[entry.category] ?? Server;
  const badge = RISK_BADGE[entry.risk];
  const { copy: copyLock, copied: lockCopied } = useCopy(entry.lockJson);
  const { copy: copySnippet, copied: snippetCopied } = useCopy(entry.gatewaySnippet);

  return (
    <div className="flex flex-col rounded-xl border border-border bg-card">
      <div className="flex flex-col gap-2 px-4 pt-4 pb-3">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border bg-background">
              <Icon aria-hidden className="size-4 text-muted-foreground" />
            </span>
            <div>
              <p className="text-sm font-semibold leading-tight text-foreground">{entry.name}</p>
              <p className="text-xs text-muted-foreground">v{entry.version}</p>
            </div>
          </div>
          <span className={cn("shrink-0 rounded-full px-2 py-0.5 text-xs font-medium", badge.className)}>
            {entry.risk}
          </span>
        </div>
        <code className="truncate font-mono text-xs text-muted-foreground">{entry.package}</code>
        <div className="flex items-center gap-3 text-xs text-muted-foreground">
          <span>{entry.toolCount} {entry.toolCount === 1 ? "tool" : "tools"}</span>
          <span aria-hidden>·</span>
          <span className="capitalize">{entry.category}</span>
        </div>
      </div>
      <div className="flex items-center gap-2 border-t border-border px-4 py-2">
        <button
          type="button"
          onClick={() => void copyLock()}
          className="rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
        >
          {lockCopied ? de.marketplacePage.copiedButton : de.marketplacePage.copyLock}
        </button>
        <button
          type="button"
          onClick={() => void copySnippet()}
          className="rounded-md border border-border bg-background px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-accent-foreground"
        >
          {snippetCopied ? de.marketplacePage.copiedButton : de.marketplacePage.copySnippet}
        </button>
      </div>
    </div>
  );
}

export function MarketplacePage() {
  const [categoryFilter, setCategoryFilter] = useState<Category | "all">("all");
  const [riskFilter, setRiskFilter] = useState<Risk | "all">("all");

  const categories = Array.from(new Set(ENTRIES.map((e) => e.category))) as Category[];
  const risks: Risk[] = ["low", "medium", "high"];

  const filtered = ENTRIES.filter((e) => {
    if (categoryFilter !== "all" && e.category !== categoryFilter) return false;
    if (riskFilter !== "all" && e.risk !== riskFilter) return false;
    return true;
  });

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold">{de.marketplacePage.title}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{de.marketplacePage.lead}</p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-muted-foreground">{de.marketplacePage.filterCategory}</span>
          <div className="flex flex-wrap gap-1">
            <button
              type="button"
              onClick={() => setCategoryFilter("all")}
              className={cn(
                "rounded-full px-2.5 py-1 text-xs font-medium transition-colors",
                categoryFilter === "all"
                  ? "bg-primary text-primary-foreground"
                  : "border border-border bg-background text-muted-foreground hover:bg-accent hover:text-accent-foreground",
              )}
            >
              {de.marketplacePage.allCategories}
            </button>
            {categories.map((c) => (
              <button
                key={c}
                type="button"
                onClick={() => setCategoryFilter(c)}
                className={cn(
                  "rounded-full px-2.5 py-1 text-xs font-medium capitalize transition-colors",
                  categoryFilter === c
                    ? "bg-primary text-primary-foreground"
                    : "border border-border bg-background text-muted-foreground hover:bg-accent hover:text-accent-foreground",
                )}
              >
                {c}
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-muted-foreground">{de.marketplacePage.filterRisk}</span>
          <div className="flex flex-wrap gap-1">
            <button
              type="button"
              onClick={() => setRiskFilter("all")}
              className={cn(
                "rounded-full px-2.5 py-1 text-xs font-medium transition-colors",
                riskFilter === "all"
                  ? "bg-primary text-primary-foreground"
                  : "border border-border bg-background text-muted-foreground hover:bg-accent hover:text-accent-foreground",
              )}
            >
              {de.marketplacePage.allRisks}
            </button>
            {risks.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => setRiskFilter(r)}
                className={cn(
                  "rounded-full px-2.5 py-1 text-xs font-medium capitalize transition-colors",
                  riskFilter === r
                    ? "bg-primary text-primary-foreground"
                    : "border border-border bg-background text-muted-foreground hover:bg-accent hover:text-accent-foreground",
                )}
              >
                {r}
              </button>
            ))}
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <p className="text-sm text-muted-foreground">No servers match the selected filters.</p>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {filtered.map((entry) => (
            <ServerCard key={entry.name} entry={entry} />
          ))}
        </div>
      )}
    </div>
  );
}
