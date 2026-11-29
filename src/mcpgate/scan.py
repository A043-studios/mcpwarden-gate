"""``mcpgate scan``: read MCP client configurations and say what lies in front of the gateway.

Static and hermetic. This module only reads files and looks at file metadata (``stat``). It never
starts a process, never opens a socket, never imports anything it reads. Every string that comes
out of a configuration is foreign input: it is made safe for a terminal (``esc``), secrets are
replaced before anything is formatted, and no value is ever put into a hash or a prefix.

See ``docs/SPEC-scan.md`` (and its section "Entscheidungen (Builder)") and ``docs/scan-limits.md``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import stat as statmod
import tomllib
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit

SCAN_VERSION = 1
MAX_BYTES = 1 << 20
MAX_DEPTH = 64
MAX_SERVERS = 2000
MAX_FINDINGS = 20000
MAX_VALUE = 200
PLACEHOLDER = "__SET_AT_RUNTIME__"
CLIENTS = ("claude-desktop", "claude-code", "cursor", "vscode", "generic")
LEVELS = ("critical", "high", "medium", "low", "info")
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

RULES = {
    "P001": ("high", "Package starter without a pinned version"),
    "P002": ("medium", "Package install confirmed automatically"),
    "P003": ("high", "Plaintext secret in configuration"),
    "P004": ("high", "Shell wrapper"),
    "P005": ("high", "Remote server"),
    "P006": ("medium", "Program from an unsafe location"),
    "P007": ("high", "Container with host access"),
    "P008": ("info", "Not routed through the gateway"),
    "P009": ("medium", "Server not in the policy"),
    "P010": ("medium", "Server outside every profile"),
    "P011": ("high", "Elevated privileges"),
    "S001": ("medium", "Configuration not checked"),
    "S002": ("medium", "Server entry not evaluated"),
}


# ----------------------------------------------------------------------------- safe text
_ESC_CATS = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"})
_ESC_EXTRA = frozenset("ᅟᅠㅤ⠀͏ﾠ")


def _tok(ch: str) -> str:
    cat = unicodedata.category(ch)
    if cat in _ESC_CATS or ch in _ESC_EXTRA or (cat == "Zs" and ch != " "):
        o = ord(ch)
        return f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}"
    return ch


def esc(value, limit: int | None = MAX_VALUE) -> str:
    """``value`` as text that is safe for a terminal: control, format (bidi), separator, private,
    unassigned characters and lone surrogates become ``\\uXXXX`` (lower-case hex). At most
    ``limit`` characters of output, shortened with an ellipsis."""
    text = value if isinstance(value, str) else str(value)
    if limit is None:
        return "".join(_tok(c) for c in text)
    src = text[:limit]
    toks = [_tok(c) for c in src]
    if len(text) <= limit and sum(map(len, toks)) <= limit:
        return "".join(toks)
    out, used = [], 0
    for t in toks:
        if used + len(t) > limit - 1:
            break
        out.append(t)
        used += len(t)
    return "".join(out) + "…"


# ----------------------------------------------------------------------------- secrets
_NAME_RE = re.compile(r"key|token|secret|password|passwd|pwd|credential|auth|bearer", re.I)
_NONSECRET_FLAG = re.compile(r"(file|path|dir|name|id|url|uri|type|mode|format|endpoint|host)$", re.I)
_PLACEHOLDERS = (
    re.compile(r"^\$\{[^}]*\}$"), re.compile(r"^\$\{\{.*\}\}$"), re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^<[^>]*>$"), re.compile(r"^env:\S*$", re.I), re.compile(r"^%[^%\s]+%$"),
)
_SCHEME_RE = re.compile(r"^(bearer|basic|token)\s+", re.I)
_P_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
_P_URLUSER = re.compile(r"(?<=://)([^/\s:@?#]+):([^/\s@?#]*)(?=@)")
_P_SIMPLE = (
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{17,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"),
)
_QUERY_SECRET = re.compile(r"([?&;])([^=&#;]*(?:key|token|secret|password|passwd|pwd|credential|auth|bearer)[^=&#;]*)=([^&#;]*)", re.I)
_PORTLIKE = re.compile(r"^(\d{1,5}(-\d{1,5})?|[\d.]+:\d+(:\d+)?|\d+:\d+(/\w+)?)$")
_NO_P_PROGS = frozenset({"docker", "podman", "npx", "npm", "pnpm", "yarn", "bunx", "bun", "uvx", "uv", "pipx"})
_ENV_TOKEN = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$", re.S)


def is_placeholder(value: str) -> bool:
    s = value.strip()
    if _SCHEME_RE.match(s):
        s = _SCHEME_RE.sub("", s, count=1).strip()
    return not s or any(rx.match(s) for rx in _PLACEHOLDERS)


def mask_text(s: str, repl: str = "***") -> tuple[str, int]:
    """``s`` with every value-pattern secret replaced by ``repl``; plus the number of characters
    replaced (0: nothing found)."""
    n = 0

    def sub(m):
        nonlocal n
        n += len(m.group(0))
        return repl

    def user(m):
        nonlocal n
        if is_placeholder(m.group(2)):
            return m.group(0)
        n += len(m.group(0))
        return repl

    s = _P_PEM.sub(sub, s)
    s = _P_URLUSER.sub(user, s)
    for rx in _P_SIMPLE:
        s = rx.sub(sub, s)
    return s, n


_SUBCMDS = frozenset({"dlx", "run", "exec", "tool", "x", "install", "create"})


def _secret_flag(flag: str, prog: str, after_target: bool = False) -> bool:
    """``after_target``: a non-flag token (package or image) already came, so ``-p`` belongs to the server."""
    name = flag.lstrip("-")
    if not flag.startswith("-") or not name:
        return False
    if len(name) == 1:
        return name == "p" and flag == "-p" and (prog not in _NO_P_PROGS or after_target)
    return bool(_NAME_RE.search(name)) and not _NONSECRET_FLAG.search(name)


def protect_argv(argv: list[str], prog: str, repl: str = "***") -> tuple[list[str], list[tuple[str, int]]]:
    """``argv`` with secrets replaced by ``repl``, and the places they were found as
    ``(where, chars)``. ``argv[0]`` is the command, the rest the arguments (``args[i-1]``)."""
    out = list(argv)
    hits: list[tuple[str, int]] = []
    skip = -1
    for i, a in enumerate(argv):
        if i == skip:
            continue
        where = "command" if i == 0 else f"args[{i - 1}]"
        after_target = any(not t.startswith("-") and t not in _SUBCMDS for t in argv[1:i])
        if a.startswith("-") and len(a) > 1:
            flag, eq, val = a.partition("=")
            if eq and _secret_flag(flag, prog, after_target):
                if not is_placeholder(val):
                    out[i] = flag + "=" + repl
                    hits.append((f"{where} ({esc(flag)})", len(val)))
                    continue
            elif not eq and _secret_flag(flag, prog, after_target) and i + 1 < len(argv):
                nxt = argv[i + 1]
                if not nxt.startswith("-") and not is_placeholder(nxt) and not (flag == "-p" and _PORTLIKE.match(nxt)):
                    out[i + 1] = repl
                    hits.append((f"args[{i}] (after {esc(flag)})", len(nxt)))
                    skip = i + 1
                    continue
        m = _ENV_TOKEN.match(a) if not a.startswith("-") else None
        if m and _NAME_RE.search(m.group(1)) and not is_placeholder(m.group(2)):
            out[i] = m.group(1) + "=" + repl
            hits.append((f"{where} ({esc(m.group(1))})", len(m.group(2))))
            continue
        masked, n = mask_text(a, repl)
        if n:
            out[i] = masked
            hits.append((where, n))
    return out, hits


def protect_mapping(items, label: str) -> list[tuple[str, int]]:
    """Secrets in ``env`` or ``headers`` (an iterable of ``(name, value)`` pairs)."""
    hits = []
    for k, v in items:
        v = str(v)
        if _NAME_RE.search(k) and not is_placeholder(v):
            hits.append((f"{label} {esc(k)}", len(v)))
        else:
            n = mask_text(v)[1]
            if n:
                hits.append((f"{label} {esc(k)}", n))
    return hits


def protect_url(url: str, repl: str = "***") -> tuple[str, list[tuple[str, int]]]:
    masked, n = mask_text(url, repl)
    hits = [("url", n)] if n else []

    def q(m):
        if is_placeholder(m.group(3)):
            return m.group(0)
        hits.append((f"url query {esc(m.group(2))}", len(m.group(3))))
        return f"{m.group(1)}{m.group(2)}={repl}"

    return _QUERY_SECRET.sub(q, masked), hits


# ----------------------------------------------------------------------------- command analysis
def prog_name(p: str) -> str:
    b = re.split(r"[\\/]", p)[-1].lower()
    for ext in (".cmd", ".exe", ".bat"):
        if b.endswith(ext):
            return b[: -len(ext)]
    return b


_SUDO_ARG_OPTS = frozenset({"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T", "-R"})
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def resolve(argv: list[str]) -> tuple[list[str], list[str]]:
    """Strip ``sudo``/``doas``/``env VAR=x`` prefixes: ``(rest, prefixes)``; ``rest[0]`` is the program."""
    i, prefixes = 0, []
    while i < len(argv):
        p = prog_name(argv[i])
        if p in ("sudo", "doas"):
            prefixes.append(p)
            i += 1
            while i < len(argv) and argv[i].startswith("-"):
                i += 2 if argv[i] in _SUDO_ARG_OPTS else 1
            continue
        if p == "env":
            i += 1
            while i < len(argv):
                a = argv[i]
                if a in ("-u", "--unset", "-C", "--chdir"):
                    i += 2
                elif a.startswith("-") or _ENV_ASSIGN.match(a):
                    i += 1
                else:
                    break
            continue
        break
    return argv[i:], prefixes


def norm_key(rest: list[str]) -> tuple[str, ...]:
    return (prog_name(rest[0]),) + tuple(rest[1:]) if rest else ()


_NPM_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$")
_PY_EXACT = re.compile(r"^\d+(?:\.\d+)*(?:[-_.]?(?:a|b|rc|alpha|beta|c|pre|preview|post|rev|r|dev)[-_.]?\d*)*(?:\+[A-Za-z0-9.]+)?$")
_LOCAL = re.compile(r"^(?:[./~\\]|file:|[A-Za-z]:[\\/])")


def npm_pinned(spec: str) -> bool | None:
    s = spec.strip()
    if not s or _LOCAL.match(s):
        return None
    if s.startswith(("git+", "github:", "gitlab:", "bitbucket:", "http://", "https://", "git://")) \
            or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):
        return bool(re.search(r"#(?:semver:)?[0-9a-f]{40}$", s))
    if s.startswith("npm:"):
        s = s[4:]
    at = s.rfind("@")
    return at > 0 and bool(_NPM_EXACT.match(s[at + 1:]))


def py_pinned(spec: str) -> bool | None:
    s = spec.strip()
    if not s or _LOCAL.match(s):
        return None
    if s.startswith(("git+", "http://", "https://")):
        return bool(re.search(r"@[0-9a-f]{7,40}(?:#.*)?$", s))
    s = re.sub(r"\[[^\]]*\]", "", s).split(";")[0].strip()
    m = re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(===|==|@)\s*(\S+)$", s)
    if not m:
        return False
    ver = m.group(2)
    if m.group(1) == "@":
        if ver.startswith(("git+", "http://", "https://")):
            return bool(re.search(r"@[0-9a-f]{7,40}(?:#.*)?$", ver))
        ver = ver.lstrip("v")
    return bool(_PY_EXACT.match(ver))


def _runner(args: list[str], valued: set[str], pkgflags: set[str], skip_value=("-c", "--call")):
    """Parse ``npx``-like arguments: ``(specs, yes_flag)``."""
    specs, yes, positional, i = [], False, None, 0
    while i < len(args):
        a = args[i]
        if a == "--":
            positional = args[i + 1] if i + 1 < len(args) else None
            break
        if a.startswith("-") and a != "-":
            name, eq, val = a.partition("=")
            if name in ("-y", "--yes"):
                yes = yes or val.lower() not in ("false", "0")
            if name in pkgflags:
                if eq:
                    specs.append(val)
                elif i + 1 < len(args):
                    specs.append(args[i + 1])
                    i += 1
            elif name in valued and not eq:
                i += 1
            elif name in skip_value:
                return [], yes
            i += 1
            continue
        positional = a
        break
    if not specs and positional is not None:
        specs = [positional]
    return specs, yes


def starter_findings(prog: str, args: list[str]) -> list[tuple[str, str, str, str]]:
    """``(id, severity, evidence, kind)`` for package starters (P001/P002); evidence is unmasked here."""
    out = []

    def check(label, specs, fn):
        for s in specs:
            if fn(s) is False:
                out.append(("P001", "high", f"{label}: {s}", "spec"))

    if prog in ("npx", "bunx"):
        specs, yes = _runner(args, {"--registry", "--cache", "--userconfig", "--prefix", "--loglevel", "--node-arg"}, {"-p", "--package"})
        check(prog, specs, npm_pinned)
        if yes and prog == "npx":
            out.append(("P002", "medium", f"{prog} -y/--yes", "yes"))
    elif prog == "npm" and args[:1] in (["exec"], ["x"]):
        specs, yes = _runner(args[1:], {"--registry", "--cache", "--userconfig", "--prefix", "--loglevel"}, {"-p", "--package"})
        check("npm exec", specs, npm_pinned)
        if yes:
            out.append(("P002", "medium", "npm exec -y/--yes", "yes"))
    elif prog in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        specs, _ = _runner(args[1:], {"--registry", "--shell-mode"}, {"-p", "--package"})
        check(f"{prog} dlx", specs, npm_pinned)
        if prog == "pnpm":
            out.append(("P002", "medium", "pnpm dlx has no install prompt", "yes"))
    elif prog == "uvx" or (prog == "uv" and args[:2] == ["tool", "run"]):
        rest = args if prog == "uvx" else args[2:]
        valued = {"-p", "--python", "--index-url", "--extra-index-url", "--index", "-i", "--default-index", "--env-file",
                  "--directory", "--cache-dir", "--config-file", "--constraint", "--override", "--with-editable",
                  "--python-platform", "--resolution", "--prerelease", "--index-strategy", "--keyring-provider",
                  "--link-mode", "--exclude-newer", "--project", "--with-requirements"}
        specs, _ = _runner(rest, valued, {"--from", "--with"})
        check("uvx" if prog == "uvx" else "uv tool run", specs, py_pinned)
    elif prog == "pipx" and args[:1] == ["run"]:
        specs, _ = _runner(args[1:], {"--python", "--pip-args", "--index-url"}, {"--spec"})
        check("pipx run", specs, py_pinned)
    elif prog == "deno" and args[:1] == ["run"]:
        for a in args[1:]:
            if re.match(r"^(https?://|npm:|jsr:)", a):
                if not re.search(r"@v?\d+\.\d+\.\d+", a):
                    out.append(("P001", "high", f"deno run: {a}", "spec"))
    return out


_D_VALUED_LONG = frozenset({
    "--add-host", "--annotation", "--attach", "--blkio-weight", "--cap-add", "--cap-drop", "--cgroup-parent",
    "--cgroupns", "--cidfile", "--cpu-period", "--cpu-quota", "--cpus", "--cpuset-cpus", "--device",
    "--dns", "--dns-option", "--dns-search", "--domainname", "--entrypoint", "--env", "--env-file", "--expose",
    "--group-add", "--health-cmd", "--hostname", "--ip", "--ipc", "--label", "--label-file", "--link", "--log-driver",
    "--log-opt", "--mac-address", "--memory", "--mount", "--name", "--network", "--net", "--network-alias",
    "--pid", "--platform", "--publish", "--pull", "--restart", "--runtime", "--security-opt", "--shm-size",
    "--stop-signal", "--stop-timeout", "--storage-opt", "--sysctl", "--tmpfs", "--ulimit", "--user", "--userns",
    "--uts", "--volume", "--volumes-from", "--workdir", "--gpus"})
_D_VALUED_SHORT = frozenset("acehlmpuvw")


def docker_run(args: list[str]):
    """``(options, image)`` of a ``docker/podman run`` command line, or None."""
    n, j = len(args), 0
    while j < n and args[j].startswith("-"):
        j += 2 if args[j] in ("--context", "-c", "--config", "-H", "--host", "--log-level", "-l") else 1
    if j < n and args[j] == "container":
        j += 1
    if j >= n or args[j] != "run":
        return None
    j += 1
    opts, image = [], None
    while j < n:
        a = args[j]
        if a == "--":
            image = args[j + 1] if j + 1 < n else None
            break
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if eq:
                opts.append((name, val))
            elif name in _D_VALUED_LONG and j + 1 < n:
                opts.append((name, args[j + 1]))
                j += 1
            else:
                opts.append((name, None))
        elif a.startswith("-") and len(a) > 1:
            if len(a) > 2 and a[1] in _D_VALUED_SHORT:
                opts.append(("-" + a[1], a[2:].lstrip("=")))
            elif a[-1] in _D_VALUED_SHORT and j + 1 < n:
                opts.append(("-" + a[-1], args[j + 1]))
                j += 1
            else:
                opts.append((a, None))
        else:
            image = a
            break
        j += 1
    return opts, image


def _home_src(src: str, home: str) -> bool:
    if src in ("~", "$HOME", "${HOME}", "%USERPROFILE%") or src.startswith(("~/", "~\\", "$HOME/", "${HOME}/", "$HOME\\")):
        return True
    h = home.rstrip("/\\")
    return bool(h) and src.rstrip("/\\") == h


def docker_risks(opts, home: str) -> list[str]:
    risks = []

    def mount(src: str, whole: str):
        if src == "/":
            risks.append("mounts the host root")
        if "docker.sock" in whole:
            risks.append("mounts the Docker socket")
        if _home_src(src, home):
            risks.append("mounts the home directory")

    for flag, val in opts:
        v = (val or "").strip()
        if flag == "--privileged" and v.lower() != "false":
            risks.append("--privileged")
        elif flag in ("--network", "--net") and v.lower() == "host":
            risks.append("host network")
        elif flag == "--pid" and v.lower() == "host":
            risks.append("host PID namespace")
        elif flag == "--cap-add":
            cap = v.upper().removeprefix("CAP_")
            if cap in ("ALL", "SYS_ADMIN"):
                risks.append(f"--cap-add {cap}")
        elif flag in ("-v", "--volume"):
            mount(v.split(":")[0], v)
        elif flag == "--mount":
            kv = dict(p.partition("=")[::2] for p in v.split(","))
            mount(kv.get("source", kv.get("src", "")), v)
    return sorted(set(risks))


def docker_image_finding(image: str) -> tuple[str, str] | None:
    """``(severity, why)`` for an image reference without a digest, None when pinned by digest."""
    if re.search(r"@[a-z0-9]+:[0-9a-f]{16,}", image, re.I):
        return None
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        tag = last.split(":", 1)[1]
        return ("high", "tag latest") if tag.lower() == "latest" else ("medium", "tag without digest")
    return "high", "no tag"


_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "fish"})
_PIPE_SHELL = re.compile(r"\b(curl|wget|iwr|irm|invoke-webrequest)\b[^|]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\|\s*(?:iex|invoke-expression)\b", re.I)


def shell_flag(prog: str, args: list[str]) -> str | None:
    for a in args:
        low = a.lower()
        if prog in _SHELLS and re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a):
            return a if len(a) <= 8 else "-c"
        if prog == "cmd" and low in ("/c", "/k"):
            return low
        if prog in ("powershell", "pwsh") and low.startswith("-") and len(low) > 1:
            x = low[1:]
            if "command".startswith(x) or "encodedcommand".startswith(x):
                return "-" + x
    return None


def unsafe_location(path: str, home: str) -> str | None:
    if not path:
        return None
    low = path.lower().replace("\\", "/")
    for pre in ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/"):
        if low.startswith(pre):
            return f"in {pre}"
    if re.match(r"^(%temp%|%tmp%|\$tmpdir|\$\{tmpdir\})", low):
        return "in a temporary directory"
    if low.startswith("~/downloads/") or "/downloads/" in low:
        return "in a Downloads directory"
    absolute = path.startswith(("/", "\\\\")) or bool(re.match(r"^[A-Za-z]:[\\/]", path))
    if not absolute and not path.startswith(("~", "%", "$")) and ("/" in path or "\\" in path):
        return "relative path"
    if path.startswith("/"):
        try:
            if os.stat(path).st_mode & statmod.S_IWOTH:
                return "file is world-writable"
            if os.stat(os.path.dirname(path) or "/").st_mode & statmod.S_IWOTH:
                return "directory is world-writable"
        except (OSError, ValueError):
            pass
    return None


# ----------------------------------------------------------------------------- data
@dataclass
class Finding:
    id: str
    severity: str
    title: str
    detail: str
    evidence: str
    cfg: str = ""
    client: str = ""
    server: str = ""

    def key(self):
        return (self.cfg, self.server, self.id, self.evidence)


@dataclass
class Entry:
    cfg: str
    client: str
    name: str
    scope: str
    kind: str                       # stdio | remote
    argv: list[str] | None = None
    env_names: list[str] = field(default_factory=list)
    url: str | None = None
    masked_cmd: list[str] = field(default_factory=list)
    policy_cmd: list[str] = field(default_factory=list)
    masked_url: str | None = None
    secret_notes: list[str] = field(default_factory=list)
    hits: int = 0


@dataclass
class Result:
    configs: list[dict] = field(default_factory=list)
    servers: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list)
    examined: list[str] = field(default_factory=list)
    usage_errors: list[str] = field(default_factory=list)
    auto: bool = True
    count: dict = field(default_factory=dict)

    def summary(self) -> dict:
        s = {lv: 0 for lv in LEVELS}
        for f in self.findings:
            s[f.severity] += 1
        s["configs"] = len(self.configs)
        s["servers"] = len(self.servers)
        s["unchecked"] = sum(1 for c in self.configs if c["status"] != "ok")
        return s


class _D(dict):
    """A JSON object that remembers every ``(key, value)`` pair, duplicates included."""
    __slots__ = ("pairs",)


def _hook(pairs):
    d = _D(pairs)
    d.pairs = pairs
    return d


# ----------------------------------------------------------------------------- reading
def strip_jsonc(text: str):
    """JSON with ``//`` and ``/* */`` comments and trailing commas to plain JSON. Returns the text,
    or the string ``"deep"`` / ``"comment"`` when nesting exceeds ``MAX_DEPTH`` / a comment is open."""
    out: list[str] = []
    i, n, depth, last_comma, in_str = 0, len(text), 0, None, False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            last_comma = None
            out.append(c)
        elif c == "/" and text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                return "comment"
            out.append(" ")
            i = j + 2
            continue
        elif c in "{[":
            depth += 1
            if depth > MAX_DEPTH:
                return "deep"
            last_comma = None
            out.append(c)
        elif c in "}]":
            depth -= 1
            if last_comma is not None:
                out[last_comma] = ""
                last_comma = None
            out.append(c)
        elif c == ",":
            out.append(c)
            last_comma = len(out) - 1
        elif c in " \t\r\n":
            out.append(c)
        else:
            last_comma = None
            out.append(c)
        i += 1
    return "".join(out)


def read_config(path: str):
    """``(status, data, reason)``. Never raises, never opens anything but a regular file."""
    try:
        st = os.stat(path)
    except OSError as exc:
        return "unreadable", None, f"cannot read ({type(exc).__name__})"
    if not statmod.S_ISREG(st.st_mode):
        return "unreadable", None, "not a regular file"
    if st.st_size > MAX_BYTES:
        return "too_large", None, f"file larger than {MAX_BYTES} bytes ({st.st_size} bytes)"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        return "unreadable", None, f"cannot read ({type(exc).__name__})"
    try:
        if not statmod.S_ISREG(os.fstat(fd).st_mode):
            return "unreadable", None, "not a regular file"
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_BYTES:
                return "too_large", None, f"file larger than {MAX_BYTES} bytes"
    except OSError as exc:
        return "unreadable", None, f"cannot read ({type(exc).__name__})"
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "invalid", None, "not valid UTF-8"
    stripped = strip_jsonc(text)
    if stripped == "deep":
        return "too_deep", None, f"nesting deeper than {MAX_DEPTH} levels"
    if stripped == "comment":
        return "invalid", None, "unterminated comment"
    try:
        data = json.loads(stripped, object_pairs_hook=_hook, parse_constant=lambda s: None, strict=False)
    except json.JSONDecodeError as exc:
        return "invalid", None, f"not valid JSON (line {exc.lineno}, column {exc.colno})"
    except (ValueError, RecursionError):
        return "invalid", None, "not valid JSON"
    return "ok", data, ""


def guess_client(path: str) -> str:
    base = os.path.basename(path)
    parent = os.path.basename(os.path.dirname(path))
    if base == "claude_desktop_config.json":
        return "claude-desktop"
    if base in (".mcp.json", ".claude.json"):
        return "claude-code"
    if base == "mcp.json" and parent == ".cursor":
        return "cursor"
    if base == "mcp.json" and parent in (".vscode", "User"):
        return "vscode"
    return "generic"


def sources(root: str, home: str, clients) -> list[tuple[str, str]]:
    want = set(clients) if clients else set(CLIENTS)
    j = os.path.join
    out: list[tuple[str, str]] = []
    if "claude-desktop" in want:
        for rel in (("Library", "Application Support", "Claude"), (".config", "Claude"), ("AppData", "Roaming", "Claude")):
            out.append((j(home, *rel, "claude_desktop_config.json"), "claude-desktop"))
    if "claude-code" in want:
        d = root
        while True:
            out.append((j(d, ".mcp.json"), "claude-code"))
            parent = os.path.dirname(d)
            if d == home or parent == d:
                break
            d = parent
        out.append((j(home, ".claude.json"), "claude-code"))
    if "cursor" in want:
        out += [(j(home, ".cursor", "mcp.json"), "cursor"), (j(root, ".cursor", "mcp.json"), "cursor")]
    if "vscode" in want:
        out += [(j(root, ".vscode", "mcp.json"), "vscode"),
                (j(home, "Library", "Application Support", "Code", "User", "mcp.json"), "vscode"),
                (j(home, ".config", "Code", "User", "mcp.json"), "vscode")]
    seen, uniq = set(), []
    for p, c in out:
        if p not in seen:
            seen.add(p)
            uniq.append((p, c))
    return uniq


def _server_lists(data, client: str):
    """``(lists, problems)``; each list is ``(scope, key, value)``."""
    lists, problems = [], []
    if not isinstance(data, _D):
        return lists, ["top level is not an object"]
    keys = {"vscode": ("servers",), "generic": ("mcpServers", "servers")}.get(client, ("mcpServers",))
    for k in keys:
        for key, val in data.pairs:
            if key == k:
                lists.append(("", k, val))
    if client in ("claude-code", "generic"):
        for key, projects in data.pairs:
            if key == "projects" and isinstance(projects, _D):
                for pname, proj in projects.pairs:
                    if isinstance(proj, _D):
                        for k2, v2 in proj.pairs:
                            if k2 == "mcpServers":
                                lists.append((str(pname), "mcpServers", v2))
    return lists, problems


# ----------------------------------------------------------------------------- one entry
def _plain(pairs, last: bool) -> dict:
    d: dict = {}
    for k, v in pairs:
        if last or k not in d:
            d[k] = v
    return d


def _scalar(v):
    if isinstance(v, str):
        return v
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return json.dumps(v)
    return None


def _fields(d: dict):
    """``(fields, problem)``; problem is a short fixed text for S002."""
    f = {"command": None, "args": [], "env": [], "headers": [], "url": None}
    cmd = d.get("command")
    if cmd is not None:
        if not isinstance(cmd, str) or not cmd.strip():
            return None, "command is not a non-empty string"
        f["command"] = cmd
    args = d.get("args")
    if args is not None:
        if not isinstance(args, list):
            return None, "args is not an array"
        conv = [_scalar(a) for a in args]
        if any(c is None for c in conv):
            return None, "args contains a non-string item"
        f["args"] = conv
    for key in ("env", "headers"):
        val = d.get(key)
        if val is None:
            continue
        if not isinstance(val, _D):
            return None, f"{key} is not an object"
        items = []
        for k, v in val.pairs:
            s = _scalar(v)
            if s is None and v is not None:
                return None, f"{key} has a non-string value"
            items.append((str(k), s if s is not None else ""))
        f[key] = items
    for key in ("url", "serverUrl"):
        u = d.get(key)
        if u is not None:
            if not isinstance(u, str) or not u.strip():
                return None, f"{key} is not a non-empty string"
            f["url"] = u
            break
    t = d.get("type")
    if t is not None and not isinstance(t, str):
        return None, "type is not a string"
    if f["command"] is None and f["url"] is None:
        return None, "neither command nor url"
    return f, None


def _is_loopback(host: str) -> bool:
    h = host.lower().strip("[]")
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


class _Ctx:
    def __init__(self, home: str, policy):
        self.home = home
        self.policy = policy
        self.policy_cmds = []
        self.allowed_servers: set[str] = set()
        if policy is not None:
            self.policy_cmds = [(n, list(s.command)) for n, s in policy.servers.items()]
            self.allowed_servers = {t.split(".", 1)[0] for tools in policy.profiles.values() for t in tools}


def _tokens_match(pattern_tok: str, tok: str) -> bool:
    if PLACEHOLDER in pattern_tok:
        rx = ".*".join(re.escape(p) for p in pattern_tok.split(PLACEHOLDER))
        return re.fullmatch(rx, tok, re.S) is not None
    return pattern_tok == tok


def _starts_equal(a: tuple[str, ...], b: tuple[str, ...]) -> bool:
    return len(a) == len(b) and all(_tokens_match(y, x) or _tokens_match(x, y) for x, y in zip(a, b))


def _analyze(ent: Entry, f: dict, ctx: _Ctx) -> list[Finding]:
    out: list[Finding] = []

    def add(fid, sev, detail, evidence):
        out.append(Finding(fid, sev, RULES[fid][1], detail, evidence, ent.cfg, ent.client, ent.name))

    hits: list[tuple[str, int]] = []
    argv = None
    prog = ""
    rest: list[str] = []
    if f["command"] is not None:
        argv = [f["command"]] + f["args"]
        rest, prefixes = resolve(argv)
        prog = prog_name(rest[0]) if rest else ""
        masked, h = protect_argv(argv, prog)
        pol, _ = protect_argv(argv, prog, PLACEHOLDER)
        hits += h
        ent.argv, ent.masked_cmd, ent.policy_cmd = argv, masked, pol
    elif f["args"]:
        _, h = protect_argv(["-"] + f["args"], "")
        hits += h
    hits += protect_mapping(f["env"], "env")
    hits += protect_mapping(f["headers"], "headers")
    ent.env_names = [k for k, _ in f["env"]]
    if f["url"] is not None:
        ent.url = f["url"]
        ent.masked_url, uh = protect_url(f["url"])
        hits += uh
    seen_where = set()
    for where, n in hits:
        if where in seen_where:
            continue
        seen_where.add(where)
        add("P003", "high", "A secret is stored in the configuration file. Reference an environment variable or a secret store instead.",
            f"{where}: value redacted ({n} chars)")
    ent.hits = len(seen_where)

    def m(s: str) -> str:
        return esc(mask_text(s)[0])

    if argv is not None:
        _stdio_checks(ent, rest, prog, prefixes, ctx, add, m, f)
    if f["url"] is not None:
        try:
            sp = urlsplit(f["url"])
            scheme, host = sp.scheme.lower(), sp.hostname or ""
        except ValueError:
            return out + [Finding("S002", "medium", RULES["S002"][1], "The entry is reported but not evaluated.",
                                  "url cannot be parsed", ent.cfg, ent.client, ent.name)]
        if scheme in ("http", "ws"):
            if not _is_loopback(host):
                add("P005", "high", "The server is reached without transport encryption and bypasses the stdio gateway.",
                    f"scheme {scheme}, host {esc(host)}")
        elif scheme in ("https", "wss"):
            add("P005", "info", "The remote server bypasses the stdio gateway; HTTP upstreams are supported from B1 on.",
                f"scheme {scheme}, host {esc(host)}")
        else:
            out.append(Finding("S002", "medium", RULES["S002"][1], "The entry is reported but not evaluated.",
                               "unsupported URL scheme", ent.cfg, ent.client, ent.name))
    return out


def _stdio_checks(ent, rest, prog, prefixes, ctx, add, m, f):
    for p in prefixes:
        add("P011", "high", "The server is started with elevated privileges.", f"started via {p}")
    if not rest:
        return
    args = rest[1:]
    for fid, sev, ev, kind in starter_findings(prog, args):
        label, _, spec = ev.partition(": ")
        if kind == "spec":
            add("P001", sev, "The package is resolved at start time, so a new (or hijacked) release runs unreviewed. Pin an exact version.",
                f"{label}: {m(spec)}")
        else:
            add(fid, sev, "The install prompt is skipped, so the package runs without a confirmation step.", esc(ev))
    if prog in ("docker", "podman"):
        parsed = docker_run(args)
        if parsed:
            opts, image = parsed
            if image is not None:
                res = docker_image_finding(image)
                if res:
                    sev, why = res
                    add("P001", sev, "The container image is resolved at start time. Pin it by digest (@sha256:...).",
                        f"{prog} run: {m(image)} ({why})")
            for risk in docker_risks(opts, ctx.home):
                add("P007", "high", "The container gets access to the host beyond what a tool server needs.", f"{prog} run {risk}")
    flag = shell_flag(prog, args)
    if flag:
        add("P004", "high", "The server is started through a shell command string, which hides what actually runs.",
            f"{prog} {flag}")
    for i, a in enumerate(rest):
        if _PIPE_SHELL.search(a):
            add("P004", "high", "A downloaded script is piped into a shell.", f"args[{max(i - 1, 0)}] pipes a download into a shell")
    why = unsafe_location(rest[0], ctx.home)
    if why:
        add("P006", "medium", "The program is started from a place others can write to or that depends on the working directory.",
            f"program {m(rest[0])}: {why}")
    elif prog in ("node", "python", "python3", "py", "ruby", "perl", "php", "bun", "deno", "bash", "sh"):
        for a in args:
            if not a.startswith("-") and ("/" in a or "\\" in a):
                w = unsafe_location(a, ctx.home)
                if w and w != "relative path":
                    add("P006", "medium", "The script is started from a place others can write to.", f"script {m(a)}: {w}")
                break
    gateway = prog == "mcpgate" or (re.match(r"^(python|py)[\d.]*$", prog) and "-m" in args
                                    and args.index("-m") + 1 < len(args) and args[args.index("-m") + 1] == "mcpgate")
    if not gateway:
        add("P008", "info", "The server is not protected by the gateway.", f"program {m(rest[0])}")
    if ctx.policy is not None and not gateway:
        key = norm_key(rest)
        match = [n for n, cmd in ctx.policy_cmds if cmd and _starts_equal(key, norm_key(resolve(cmd)[0]))]
        if not match:
            add("P009", "medium", "The server is configured in the client but absent from the policy (compared by start command).",
                "no policy server with this start command")
        elif not any(n in ctx.allowed_servers for n in match):
            add("P010", "medium", "The policy lists the server but no profile allows any of its tools.",
                f"policy server {esc(match[0])}: no tool in any profile")


def _process_entry(cfg, client, scope, name, raw, ctx, res: Result) -> None:
    """Evaluate one server entry; appends to ``res``."""
    sc = f" (project {esc(scope)})" if scope else ""

    def s002(why):
        res.findings.append(Finding("S002", "medium", RULES["S002"][1],
                                    "The entry is reported but not evaluated." + sc, why, cfg, client, name))

    if not isinstance(raw, _D):
        return s002("entry is not an object")
    variants = [_plain(raw.pairs, True)]
    first = _plain(raw.pairs, False)
    if first != variants[0]:
        variants.append(first)
    seen, produced, registered = set(), False, False
    for d in variants:
        fields, problem = _fields(d)
        if fields is None:
            if not produced:
                s002(problem)
                produced = True
            continue
        produced = True
        ent = Entry(cfg, client, name, scope, "stdio" if fields["command"] is not None else "remote")
        fs = _analyze(ent, fields, ctx)
        for x in fs:
            k = (x.id, x.severity, x.evidence)
            if k in seen:
                continue
            seen.add(k)
            if sc:
                x.detail += sc
            res.findings.append(x)
        if registered:
            continue
        registered = True
        res.entries.append(ent)
        res.servers.append({
            "config": cfg, "client": client, "name": esc(name), "kind": ent.kind,
            "command": [esc(c) for c in ent.masked_cmd] if ent.kind == "stdio" else [],
            "url": esc(ent.masked_url) if ent.masked_url is not None else None,
        })
        res.count[cfg] = res.count.get(cfg, 0) + 1


# ----------------------------------------------------------------------------- scan
def scan(root: str, home: str, paths=None, clients=None, policy=None) -> Result:
    res = Result()
    root, home = os.path.abspath(root), os.path.abspath(home)
    ctx = _Ctx(home, policy)
    explicit = bool(paths)
    res.auto = not explicit
    if explicit:
        forced = clients[0] if clients and len(clients) == 1 else None
        todo, seen = [], set()
        for p in paths:
            ap = os.path.abspath(p)
            if ap not in seen:
                seen.add(ap)
                todo.append((ap, forced or guess_client(ap)))
    else:
        todo = [(p, c) for p, c in sources(root, home, clients) if os.path.lexists(p)]
    for path, client in todo:
        res.examined.append(path)
        status, data, reason = read_config(path)
        if explicit and (status == "unreadable"):
            res.usage_errors.append(f"cannot read {esc(path, None)}: {reason}")
            continue
        if status != "ok":
            res.findings.append(Finding("S001", "medium", RULES["S001"][1],
                                        "This path was not checked.", reason, path, client, ""))
            res.configs.append({"path": path, "client": client, "status": status, "servers": 0})
            continue
        lists, problems = _server_lists(data, client)
        status = "invalid" if problems else "ok"
        for pr in problems:
            res.findings.append(Finding("S001", "medium", RULES["S001"][1], "This path was not checked.", pr, path, client, ""))
        entries = []
        for scope, key, val in lists:
            if not isinstance(val, _D):
                status = "invalid"
                res.findings.append(Finding("S001", "medium", RULES["S001"][1], "This path was not (fully) checked.",
                                            f"server list {esc(key)} is not an object", path, client, ""))
                continue
            entries += [(scope, n, v) for n, v in val.pairs]
        total = len(entries)
        for scope, n, v in entries[:MAX_SERVERS]:
            _process_entry(path, client, scope, n, v, ctx, res)
        if total > MAX_SERVERS:
            res.findings.append(Finding("S001", "medium", RULES["S001"][1], "The server list was cut off.",
                                        f"truncated: {MAX_SERVERS} of {total} servers evaluated", path, client, ""))
        res.configs.append({"path": path, "client": client, "status": status, "servers": res.count.get(path, 0)})
    res.findings.sort(key=Finding.key)
    if len(res.findings) > MAX_FINDINGS:
        total = len(res.findings)
        res.findings = res.findings[:MAX_FINDINGS]
        res.findings.append(Finding("S001", "medium", RULES["S001"][1], "The finding list was cut off.",
                                    f"truncated: {MAX_FINDINGS} of {total} findings kept", "", "", ""))
    res.configs.sort(key=lambda c: c["path"])
    res.servers.sort(key=lambda s: (s["config"], s["name"], s["kind"], s["command"], s["url"] or ""))
    return res


# ----------------------------------------------------------------------------- output
def _home_form(path: str, home: str) -> str:
    h = home.rstrip("/\\")
    if h and (path == h or path.startswith(h + os.sep)):
        return "~" + path[len(h):]
    return path


def render_text(res: Result, home: str) -> str:
    home = os.path.abspath(home)
    by_cfg: dict[str, list[Finding]] = {}
    for f in res.findings:
        by_cfg.setdefault(f.cfg, []).append(f)
    servers_by_cfg: dict[str, list[dict]] = {}
    for s in res.servers:
        servers_by_cfg.setdefault(s["config"], []).append(s)
    lines = []
    for c in res.configs:
        p = c["path"]
        lines.append(f"{esc(_home_form(p, home), None)}  ({c['client']})  [{c['status']}, {c['servers']} server(s)]")
        fs = by_cfg.get(p, [])
        for f in fs:
            if not f.server and f.id.startswith("S"):
                lines.append(f"  {f.id}  {f.severity:<8}{f.title}: {f.evidence}")
        names = sorted({s["name"] for s in servers_by_cfg.get(p, [])} | {esc(f.server) for f in fs if f.server})
        for nm in names:
            kinds = sorted({s["kind"] for s in servers_by_cfg.get(p, []) if s["name"] == nm})
            lines.append(f"  {nm}" + (f"  ({'/'.join(kinds)})" if kinds else ""))
            mine = [f for f in fs if f.server and esc(f.server) == nm]
            if not mine:
                lines.append("    no findings")
            for f in mine:
                lines.append(f"    {f.id}  {f.severity:<8}{f.title}: {f.evidence}")
        lines.append("")
    for f in res.findings:
        if not f.cfg:
            lines.append(f"{f.id}  {f.severity:<8}{f.title}: {f.evidence}")
    s = res.summary()
    lines.append("Summary: " + ", ".join(f"{s[lv]} {lv}" for lv in LEVELS) +
                 f"; {s['configs']} config(s), {s['servers']} server(s), {s['unchecked']} path(s) not checked")
    return "\n".join(lines) + "\n"


def render_json(res: Result) -> str:
    doc = {
        "scan_version": SCAN_VERSION,
        "configs": [{"path": esc(c["path"], None), "client": c["client"], "status": c["status"], "servers": c["servers"]}
                    for c in res.configs],
        "servers": [{**s, "config": esc(s["config"], None)} for s in res.servers],
        "findings": [{"id": f.id, "severity": f.severity, "config": esc(f.cfg, None), "client": f.client,
                      "server": esc(f.server), "title": f.title, "detail": f.detail, "evidence": f.evidence}
                     for f in res.findings],
        "summary": res.summary(),
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def _uri(path: str, root: str) -> str:
    root = os.path.abspath(root)
    if path.startswith(root.rstrip(os.sep) + os.sep):
        return quote(path[len(root.rstrip(os.sep)) + 1:].replace(os.sep, "/"), safe="/", errors="replace")
    return "file://" + quote(path.replace(os.sep, "/"), safe="/:", errors="replace")


def render_sarif(res: Result, root: str) -> str:
    from . import __version__
    ids = sorted({f.id for f in res.findings})
    results = []
    for f in res.findings:
        r = {"ruleId": f.id, "level": _SARIF_LEVEL[f.severity], "message": {"text": f"{f.title}: {f.evidence}"}}
        if f.cfg:
            loc = {"physicalLocation": {"artifactLocation": {"uri": _uri(f.cfg, root)}}}
            if f.server:
                loc["logicalLocations"] = [{"name": esc(f.server), "kind": "module"}]
            r["locations"] = [loc]
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "mcpgate", "version": __version__, "rules": [
                {"id": i, "shortDescription": {"text": RULES[i][1]},
                 "defaultConfiguration": {"level": _SARIF_LEVEL[RULES[i][0]]}} for i in ids]}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def fails(res: Result, level: str) -> bool:
    return level != "never" and any(RANK[f.severity] >= RANK[level] for f in res.findings)


# ----------------------------------------------------------------------------- --suggest-policy
def _tstr(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif 0xD800 <= o <= 0xDFFF:
            out.append("\\ufffd")
        else:
            out.append(_tok(ch))
    out.append('"')
    return "".join(out)


def _tname(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", raw) or "server"


def suggest_policy(res: Result) -> tuple[str, int]:
    """A starting ``gateway.toml`` from the stdio servers found. No tools, no rights (deny by default)."""
    L = ["# Erzeugt von `mcpgate scan`. Unvollständig: keine Tools, kein Profil mit Rechten. Dann `review`/`derive`.",
         "", "[gateway]", 'owner = ""', "egress_allow = []", 'lockfile = "mcp.lock.json"',
         'audit_log = "audit/"', 'initial_labels = ["D"]', ""]
    stdio = sorted((e for e in res.entries if e.kind == "stdio" and e.policy_cmd),
                   key=lambda e: (e.cfg, e.name, e.scope, e.policy_cmd))
    remote = sorted((e for e in res.entries if e.kind == "remote"), key=lambda e: (e.cfg, e.name, e.scope, e.masked_url or ""))
    done: set[tuple[str, ...]] = set()
    names: set[str] = set()
    blocks = []
    for e in stdio:
        key = norm_key(resolve(e.policy_cmd)[0])
        if key in done:
            continue
        done.add(key)
        base = _tname(e.name)
        name, n = base, 1
        while name in names:
            n += 1
            name = f"{base}_{n}"
        names.add(name)
        b = []
        if e.env_names:
            b.append("# env: " + ", ".join(esc(k) for k in e.env_names) + " (zur Laufzeit aus der Umgebung setzen, nie einchecken)")
        if PLACEHOLDER in "\0".join(e.policy_cmd):
            b.append(f"# {PLACEHOLDER}: ein Geheimnis stand im Original; absichtlich ungültig, vor dem Start zur Laufzeit setzen")
        b += [f"[servers.{name}]",
              "command = [" + ", ".join(_tstr(c) for c in e.policy_cmd) + "]",
              'trust = "third_party"', ""]
        blocks += b
    for e in remote:
        L.append(f"# remote, nicht unterstützt bis B1: {esc(e.name)} ({esc(e.masked_url or '')})")
    if remote:
        L.append("")
    L += blocks
    L += ["# Kein Tool bekannt (das liefern `review`/`derive`). Zum Füllen: Tools als \"server.tool\" in allow eintragen.",
          "[profiles.default]", "allow = []", ""]
    text = "\n".join(L)
    tomllib.loads(text)                  # never write a file the loader cannot read
    return text, len(names)
