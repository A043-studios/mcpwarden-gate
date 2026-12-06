import { useState, useCallback } from "react";
import type { Dashboard } from "@/hooks/use-dashboard";
import { de } from "@/i18n/de";
import { cn } from "@/lib/utils";

const MACOS_UI_PLIST_PATH = "~/Library/LaunchAgents/xyz.a043.mcpwarden-ui.plist";
const MACOS_UI_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>xyz.a043.mcpwarden-ui</string>
  <key>ProgramArguments</key>
  <array>
    <string>/path/to/mcpwarden-ui</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/tmp/mcpwarden-ui.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/mcpwarden-ui.err</string>
</dict>
</plist>`;
const MACOS_UI_LOAD = `launchctl load ${MACOS_UI_PLIST_PATH}`;

const MACOS_GATE_PLIST_PATH = "~/Library/LaunchAgents/xyz.a043.mcpwarden-gate.plist";
const MACOS_GATE_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>xyz.a043.mcpwarden-gate</string>
  <key>ProgramArguments</key>
  <array>
    <string>/path/to/mcpwarden-gate</string>
    <string>start</string>
    <string>--policy</string>
    <string>/path/to/gateway.toml</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/tmp/mcpwarden-gate.log</string>
  <key>StandardErrorPath</key>
  <string>/tmp/mcpwarden-gate.err</string>
</dict>
</plist>`;
const MACOS_GATE_LOAD = `launchctl load ${MACOS_GATE_PLIST_PATH}`;

const LINUX_UI_UNIT_PATH = "~/.config/systemd/user/mcpwarden-ui.service";
const LINUX_UI_UNIT = `[Unit]
Description=mcpwarden-ui dashboard
After=network.target

[Service]
ExecStart=/path/to/mcpwarden-ui
Restart=on-failure

[Install]
WantedBy=default.target`;
const LINUX_UI_CMD = "systemctl --user enable --now mcpwarden-ui";

const LINUX_GATE_UNIT_PATH = "~/.config/systemd/user/mcpwarden-gate.service";
const LINUX_GATE_UNIT = `[Unit]
Description=mcpwarden-gate policy gateway
After=network.target

[Service]
ExecStart=/path/to/mcpwarden-gate start --policy /path/to/gateway.toml
Restart=on-failure

[Install]
WantedBy=default.target`;
const LINUX_GATE_CMD = "systemctl --user enable --now mcpwarden-gate";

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
      {copied ? de.servicePage.copied : de.servicePage.copyBtn}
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

function Section({ title, filePath, plist, loadCmd }: { title: string; filePath: string; plist: string; loadCmd: string }) {
  return (
    <div className="flex flex-col gap-3">
      <h2 className="text-base font-semibold">{title}</h2>
      <p className="text-xs text-muted-foreground">
        {de.servicePage.fileNote} <code className="font-mono">{filePath}</code>
      </p>
      <CodeBlock code={plist} />
      <p className="text-xs font-medium text-muted-foreground">{de.servicePage.loadCmd}</p>
      <CodeBlock code={loadCmd} />
    </div>
  );
}

type Tab = "mac" | "linux";

export function ServicePage({ d: _d }: { d: Dashboard }) {
  const [tab, setTab] = useState<Tab>("mac");

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h1 className="text-xl font-bold">{de.servicePage.title}</h1>
        <p className="mt-1 text-sm text-muted-foreground">{de.servicePage.lead}</p>
      </div>

      <div
        role="note"
        className="rounded-xl border border-warn/40 bg-warn-bg px-4 py-3 text-sm text-warn"
      >
        {de.servicePage.noteReplacePaths}
      </div>

      <div className="flex gap-2 border-b border-border">
        {(["mac", "linux"] as Tab[]).map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => setTab(t)}
            className={cn(
              "px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px",
              tab === t
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground",
            )}
          >
            {t === "mac" ? de.servicePage.tabMac : de.servicePage.tabLinux}
          </button>
        ))}
      </div>

      {tab === "mac" && (
        <div className="flex flex-col gap-8">
          <Section
            title={de.servicePage.uiSection}
            filePath={MACOS_UI_PLIST_PATH}
            plist={MACOS_UI_PLIST}
            loadCmd={MACOS_UI_LOAD}
          />
          <Section
            title={de.servicePage.gatewaySection}
            filePath={MACOS_GATE_PLIST_PATH}
            plist={MACOS_GATE_PLIST}
            loadCmd={MACOS_GATE_LOAD}
          />
        </div>
      )}

      {tab === "linux" && (
        <div className="flex flex-col gap-8">
          <Section
            title={de.servicePage.uiSection}
            filePath={LINUX_UI_UNIT_PATH}
            plist={LINUX_UI_UNIT}
            loadCmd={LINUX_UI_CMD}
          />
          <Section
            title={de.servicePage.gatewaySection}
            filePath={LINUX_GATE_UNIT_PATH}
            plist={LINUX_GATE_UNIT}
            loadCmd={LINUX_GATE_CMD}
          />
        </div>
      )}
    </div>
  );
}
