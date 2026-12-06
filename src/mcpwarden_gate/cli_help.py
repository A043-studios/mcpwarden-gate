"""Help texts of the command line: one overview, and one page per command with only that command's options.

The parser in ``__main__`` stays ONE parser (options can still come in any order, existing calls keep working); this
module only decides what ``-h`` prints. Which option belongs to which command is read from the option's own help text
("scan: ...", "review, lock: ...", "derive/test: ...") plus a small table for the options that have no such prefix
(``COMMON``) or that more commands use than their text says (``EXTRA``). An option the table does not know (a new one
that nobody classified yet) is shown on every command page under "Other options" instead of being hidden.
"""

from __future__ import annotations

import argparse
import copy
import re
import sys

# name -> (group, one line, usage tail, examples)
COMMANDS: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "init": ("Get started", "Scan client configs and write a starter gateway.toml (non-interactive)", "[--policy-out PATH] [--force]",
             ("mcpwarden-gate init", "mcpwarden-gate init --policy-out my-policy.toml")),
    "add": ("Get started", "Add one server from your client config: start it once in quarantine, show its tools, lock them", "SERVER [--policy PATH]",
            ("mcpwarden-gate add files --policy gateway.toml",)),
    "update": ("Get started", "Re-check a server after an update: show what changed in its tools and lock the new state", "SERVER [--policy PATH]",
               ("mcpwarden-gate update files --policy gateway.toml",)),
    "run": ("Run", "Start the gateway on stdio between a client and the servers of the policy", "[--policy PATH] [--profile NAME]",
            ("mcpwarden-gate run --policy gateway.toml --profile default",)),
    "review": ("Run", "List the tools of every server and mark what is new or changed against the lock file", "[--policy PATH] [--start-changed]",
               ("mcpwarden-gate review --policy gateway.toml",)),
    "lock": ("Run", "Write the lock file: fingerprints of every start command and every tool definition", "[--policy PATH] [--start-changed]",
             ("mcpwarden-gate lock --policy gateway.toml",)),
    "probe": ("Run", "Attack your own policy with known bad destinations and report what gets through", "[--policy PATH] [--profile NAME]",
              ("mcpwarden-gate probe --policy gateway.toml",)),
    "serve": ("Run", "Start the gateway as an HTTP MCP server (Streamable HTTP transport)", "[--policy PATH] [--host HOST] [--port PORT] [--token TOKEN]",
              ("mcpwarden-gate serve --policy gateway.toml --token $MCPWARDEN_TOKEN",
               "MCPWARDEN_TOKEN=secret mcpwarden-gate serve --policy gateway.toml --port 8080")),
    "approve": ("Approvals", "Read and decide the open approval requests of the local inbox", "[--policy PATH] [--list | --once] [--explain] [--init]",
                ("mcpwarden-gate approve --init", "mcpwarden-gate approve --list")),
    "scan": ("Inspect", "Check client configurations for risky server entries (static, nothing is started)", "[--root DIR] [--client NAME] [--format text|json|sarif]",
             ("mcpwarden-gate scan", "mcpwarden-gate scan --format sarif --out scan.sarif --fail-on high")),
    "diff": ("Inspect", "Compare two policy files and say whether the new one allows more", "OLD NEW [--fail-on widening|changed|never]",
             ("mcpwarden-gate diff old.toml new.toml --fail-on widening",)),
    "explain": ("Inspect", "Dry run: what would the gateway decide for one call, and which control decides", "--tool SERVER.TOOL [--args JSON]",
                ("mcpwarden-gate explain --tool mail.send_email --args '{\"to\": \"a@example.org\"}'",)),
    "report": ("Inspect", "Write a static HTML report from the audit log", "[--log PATH] [--out FILE]",
               ("mcpwarden-gate report --log audit/ --out report.html",)),
    "evidence": ("Inspect", "Check the audit log's hash chain, or seal and verify an evidence bundle", "[--verify-log | --seal PATH | --verify PATH]",
                 ("mcpwarden-gate evidence --verify-log --policy gateway.toml",)),
    "anchor": ("Inspect", "Externally anchor the audit log's hash chain head, or verify it against the last anchor", "[--policy PATH] [--verify-log | --once]",
               ("mcpwarden-gate anchor --policy gateway.toml --once",
                "mcpwarden-gate anchor --policy gateway.toml --verify-log")),
    "derive": ("Policy tools", "Derive a starting policy from a trace of benign tool calls", "--traces FILE --meta FILE [--out FILE]",
               ("mcpwarden-gate derive --traces traces.json --meta meta.json --out derived.toml",)),
    "test": ("Policy tools", "Replay a benign trace against the policy and report what it would block", "--traces FILE [--policy PATH] [--profile NAME]",
             ("mcpwarden-gate test --traces traces.json --policy gateway.toml",)),
    "export": ("Policy tools", "Export the policy in a plain, readable form", "[--policy PATH] [--out FILE]",
               ("mcpwarden-gate export --policy gateway.toml --out -",)),
    "log": ("Inspect", "Manage the audit log: prune rotated log files that are past the retention window", "prune [--policy PATH]",
            ("mcpwarden-gate log prune --policy gateway.toml",)),
    "hook": ("Hooks", "Claude Code PreToolUse hook — reads a hook event from stdin and writes allow/block to stdout", "[--policy PATH] [--print-config]",
             ("mcpwarden-gate hook --policy gateway.toml", "mcpwarden-gate hook --print-config")),
    "client": ("Run", "Manage named clients with token hashes (add / list / revoke)", "--client-subcommand <add|list|revoke> [--name NAME] [--client-profile PROFILE] [--expires DATE] [--policy PATH]",
               ("mcpwarden-gate client --client-subcommand add --name alice --policy gateway.toml",
                "mcpwarden-gate client --client-subcommand list --policy gateway.toml",
                "mcpwarden-gate client --client-subcommand revoke --name alice --policy gateway.toml")),
    "log": ("Inspect", "Manage audit log segments: delete rotated segments older than audit_retention_days", "prune [--policy PATH]",
            ("mcpwarden-gate log prune --policy gateway.toml",)),
    "oauth-login": ("Run", "OAuth 2.1 PKCE login to an upstream server that requires OAuth (browser + loopback callback)", "SERVER [--policy PATH]",
                    ("mcpwarden-gate oauth-login my-remote --policy gateway.toml",)),
    "compliance": ("Inspect", "Generate a SOC2 or DORA compliance report from the audit log", "--format soc2|dora [--since DATE] [--until DATE] [--out FILE]",
                   ("mcpwarden-gate compliance --format soc2 --policy gateway.toml --out soc2.json",
                    "mcpwarden-gate compliance --format dora --since 2026-01-01 --out dora.json")),
}

# commands that ``manage_cli`` parses itself (their own ``--help`` page comes from there)
EXTERNAL_COMMANDS: tuple[tuple[str, str], ...] = (
    ("apply-change", "Apply a proposed policy change after showing it in this terminal"),
    ("manage-log", "Check (--verify) or repair (--repair) the change log of the settings page"),
)

_ALL = list(COMMANDS)
# options without a "command:" prefix in their help text
COMMON: dict[str, list[str]] = {
    "--policy": [c for c in _ALL if c not in ("derive", "diff")],
    "--profile": ["run", "probe", "test", "explain"],
    "--verbose": ["run"],
}
# options that more commands use than their help text says
EXTRA: dict[str, list[str]] = {
    "--out": ["diff", "explain"],
    "--force": ["diff"],
    "--home": ["init", "add", "update"],
    "--client": ["init", "add", "update"],
    "--root": ["init"],
    "--path": ["init"],
    "--format": ["init"],
    "--yes": ["init"],
    "--timeout": ["init"],
    "--host": ["serve"],
    "--port": ["serve"],
    "--token": ["serve"],
    "--since": ["compliance"],
    "--until": ["compliance"],
    "--audit-log": ["compliance"],
}
_PREFIX = re.compile(r"(?:^|; )([a-z][a-z ,/\-]*): ")


def _commands_of(action: argparse.Action) -> set[str] | None:
    """Commands an option is for; None if nothing says (then it is shown everywhere)."""
    flag = action.option_strings[0]
    found: set[str] = set(COMMON.get(flag, ())) | set(EXTRA.get(flag, ()))
    for seg in _PREFIX.findall(action.help or ""):
        found |= {t for t in re.split(r"[ ,/]+", seg) if t in COMMANDS}
    return found or None


_SEG = re.compile(r"([a-z][a-z ,/\-]*): (.*)", re.S)


def _help_for(action: argparse.Action, command: str) -> argparse.Action:
    """A copy of the option whose help keeps only what is said for this command (and drops the 'scan:' prefix)."""
    kept: list[str] = []
    for seg in (action.help or "").split("; "):
        m = _SEG.match(seg)
        if m is None:
            kept.append(seg)
        elif command in {t for t in re.split(r"[ ,/]+", m.group(1)) if t in COMMANDS}:
            kept.append(m.group(2))
    out = copy.copy(action)
    out.help = "; ".join(kept) if kept else action.help
    return out


def overview() -> str:
    width = max(len(c) for c in COMMANDS) + 2
    lines = ["usage: mcpwarden-gate <command> [options]", "",
             "Policy gateway for the Model Context Protocol. It sits between an AI client and its MCP servers", "and decides every tool call.", ""]
    group = None
    for name, (grp, one, _tail, _ex) in COMMANDS.items():
        if grp != group:
            lines += ([""] if group else []) + [grp + ":"]
            group = grp
        lines.append(f"  {name.ljust(width)}{one}")
    # the settings page (docs/SPEC-manage.md): parsed by manage_cli, so not in COMMANDS and not in the main parser
    lines += ["", "Settings page:"] + [f"  {n.ljust(width)}{one}" for n, one in EXTERNAL_COMMANDS]
    lines += ["", "Options differ per command: run 'mcpwarden-gate <command> --help' for the page of one command.",
              "First time? Start with 'mcpwarden-gate init'."]
    return "\n".join(lines) + "\n"


def command_help(command: str, main_parser: argparse.ArgumentParser) -> str:
    _grp, one, tail, examples = COMMANDS[command]
    sub = argparse.ArgumentParser(prog=f"mcpwarden-gate {command}", usage=f"mcpwarden-gate {command} {tail}",
                                  description=one, add_help=False, formatter_class=argparse.RawDescriptionHelpFormatter)
    own: list[argparse.Action] = []
    other: list[argparse.Action] = []
    for act in main_parser._actions:
        if not act.option_strings or isinstance(act, argparse._HelpAction):
            continue
        cmds = _commands_of(act)
        (other if cmds is None else own if command in cmds else []).append(act)  # type: ignore[arg-type]
    g = sub.add_argument_group("Options")
    for act in own:
        g._add_action(_help_for(act, command))
    if other:
        o = sub.add_argument_group("Other options (not yet assigned to a command)")
        for act in other:
            o._add_action(act)
    sub.add_argument_group("General").add_argument("-h", "--help", action="help", help="show this page")
    sub.epilog = "Examples:\n" + "\n".join(f"  {e}" for e in examples) + "\n\nAll commands: mcpwarden-gate --help"
    return sub.format_help()


def maybe_help(argv: list[str] | None, main_parser: argparse.ArgumentParser) -> int | None:
    """Print the help for ``-h/--help`` (or the overview for a call without a command); None if this is a normal call."""
    args = list(sys.argv[1:] if argv is None else argv)
    if "--" in args:
        args = args[:args.index("--")]
    if "-h" in args or "--help" in args:
        cmd = next((t for t in args if t in COMMANDS), None)
        sys.stdout.write(command_help(cmd, main_parser) if cmd else overview())
        return 0
    if not args:
        sys.stderr.write(overview())
        return 2
    return None
