"""Interactive wizard to generate a starter policy.toml for new users."""

from __future__ import annotations

import os

KNOWN_SERVERS = [
    {"name": "filesystem", "trust": "official",
     "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "{path}"],
     "description": "Lokale Dateisystem-Zugriffe"},
    {"name": "brave-search", "trust": "official",
     "command": ["npx", "-y", "@modelcontextprotocol/server-brave-search"],
     "description": "Brave-Suchmaschine (braucht BRAVE_API_KEY)"},
    {"name": "fetch", "trust": "official",
     "command": ["uvx", "mcp-server-fetch"],
     "description": "HTTP-Fetch für Webseiten"},
    {"name": "github", "trust": "official",
     "command": ["npx", "-y", "@modelcontextprotocol/server-github"],
     "description": "GitHub-API (braucht GITHUB_TOKEN)"},
    {"name": "sqlite", "trust": "official",
     "command": ["uvx", "mcp-server-sqlite", "--db-path", "{path}"],
     "description": "SQLite-Datenbank"},
    {"name": "playwright", "trust": "community",
     "command": ["npx", "-y", "@playwright/mcp"],
     "description": "Browser-Automatisierung"},
    {"name": "memory", "trust": "official",
     "command": ["npx", "-y", "@modelcontextprotocol/server-memory"],
     "description": "Persistenter Speicher"},
]


def generate_policy_toml(servers: list, audit_log: str) -> str:
    """Generate a TOML policy string for the given servers and audit log path."""
    lines = []
    lines.append('[controls]')
    lines.append('approval = "none"')
    lines.append('')
    lines.append('[audit]')
    lines.append('log = "' + audit_log + '"')
    lines.append('')
    for srv in servers:
        lines.append('[[servers]]')
        lines.append('name = "' + srv["name"] + '"')
        lines.append('trust = "' + srv["trust"] + '"')
        cmd_parts = ['"' + c + '"' for c in srv["command"]]
        lines.append('command = [' + ', '.join(cmd_parts) + ']')
        lines.append('')
    return '\n'.join(lines)


def run_init_wizard(policy_path: str, force: bool = False) -> int:
    """Run the interactive init wizard and write a policy.toml.

    Returns 0 on success, 1 when the user aborts.
    """
    if os.path.exists(policy_path) and not force:
        try:
            answer = input("Datei " + policy_path + " existiert. Überschreiben? [j/N] ")
        except (EOFError, KeyboardInterrupt):
            print()
            return 1
        if answer.strip().lower() != "j":
            return 1

    print("mcpwarden-gate init — Policy-Wizard")
    print()
    print("Welche MCP-Server willst du schützen?")
    print()
    for i, srv in enumerate(KNOWN_SERVERS, 1):
        print("  " + str(i) + ". " + srv["name"] + " (" + srv["trust"] + ") — " + srv["description"])
    print("  " + str(len(KNOWN_SERVERS) + 1) + ". Anderer Server")
    print()

    try:
        raw = input("Nummern (kommagetrennt, z.B. 1,3): ")
    except (EOFError, KeyboardInterrupt):
        print()
        return 1

    chosen_indices = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            n = int(part)
            if 1 <= n <= len(KNOWN_SERVERS):
                chosen_indices.append(n - 1)
        except ValueError:
            pass

    selected_servers = []
    for idx in chosen_indices:
        srv = dict(KNOWN_SERVERS[idx])
        cmd = list(srv["command"])
        if "{path}" in cmd:
            path_pos = cmd.index("{path}")
            try:
                path_val = input("Pfad für " + srv["name"] + ": ")
            except (EOFError, KeyboardInterrupt):
                print()
                path_val = "/tmp"
            cmd[path_pos] = path_val.strip() or "/tmp"
        srv["command"] = cmd
        selected_servers.append(srv)

    try:
        audit_input = input("Audit-Log-Pfad (Enter für ./audit.jsonl): ")
    except (EOFError, KeyboardInterrupt):
        print()
        audit_input = ""
    audit_log = audit_input.strip() or "./audit.jsonl"

    toml_content = generate_policy_toml(selected_servers, audit_log)
    with open(policy_path, "w", encoding="utf-8") as f:
        f.write(toml_content)

    print()
    print("Fertig! " + policy_path + " wurde erstellt.")
    print()
    print("Nächste Schritte:")
    print("  1. Starte das Gateway:")
    print("     mcpwarden-gate start --policy " + policy_path)
    print("  2. Richte den Hook in ~/.claude/settings.json ein:")
    print("     mcpwarden-gate hook-snippet")
    print("  3. Öffne das Dashboard:")
    print("     mcpwarden-ui --policy " + policy_path)
    return 0
