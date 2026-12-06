"""``mcpwarden-gate scan``: read MCP client configurations and say what lies in front of the gateway.

Static and hermetic. This module only reads files and looks at file metadata (``stat``). It never
starts a process, never opens a socket, never imports anything it reads. Every string that comes
out of a configuration is foreign input: it is made safe for a terminal (``esc``), secrets are
replaced before anything is formatted, and no value is ever put into a hash or a prefix.

See ``docs/SPEC-scan.md`` (and its section "Entscheidungen (Builder)") and ``docs/scan-limits.md``.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import posixpath
import re
import shlex
import stat as statmod
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import quote, unquote, urlsplit

SCAN_VERSION = 1
MAX_BYTES = 1 << 20
MAX_DEPTH = 64
MAX_SERVERS = 2000
MAX_FINDINGS = 20000
MAX_VALUE = 200
MAX_WORK = 100_000           # arguments, variables and headers examined per file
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
    "S001": ("high", "Configuration not checked"),
    "S002": ("medium", "Server entry not evaluated"),
}


# ----------------------------------------------------------------------------- safe text
_ESC_CATS = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"})
_ESC_EXTRA = frozenset("ᅟᅠㅤ⠀͏ﾠ")


def _is_vs(o: int) -> bool:
    return 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF


def _tok(ch: str, base: bool = True) -> str:
    """``ch`` as it may be shown; ``base``: a visible base character precedes it (a combining mark
    without one is escaped). Variation selectors and enclosing marks are always escaped, and a real
    backslash is doubled, so a literal ``\\u001b`` in foreign text differs from an escaped ESC."""
    if ch == "\\":
        return "\\\\"
    cat = unicodedata.category(ch)
    o = ord(ch)
    if cat in _ESC_CATS or ch in _ESC_EXTRA or (cat == "Zs" and ch != " ") or cat == "Me" or _is_vs(o) \
            or (cat in ("Mn", "Mc") and not base):
        return f"\\u{o:04x}" if o <= 0xFFFF else f"\\U{o:08x}"
    return ch


def _toks(text: str) -> list[str]:
    out, base = [], False
    for ch in text:
        t = _tok(ch, base)
        out.append(t)
        cat = unicodedata.category(ch)
        if t != ch:
            base = False
        elif cat[0] in "LNPS":
            base = True
        elif cat[0] != "M":
            base = False
    return out


def esc(value, limit: int | None = MAX_VALUE) -> str:
    """``value`` as text that is safe for a terminal: control, format (bidi), separator, private,
    unassigned characters, variation selectors, enclosing and stray combining marks and lone
    surrogates become ``\\uXXXX`` (lower-case hex), a backslash becomes ``\\\\``. At most ``limit``
    characters of output, shortened with an ellipsis."""
    text = value if isinstance(value, str) else str(value)
    if limit is None:
        return "".join(_toks(text))
    src = text[:limit]
    toks = _toks(src)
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
# Strings longer than CAP are never run through the (backtracking) patterns as a whole: they are
# scanned window by window, shown cut off, and an over-long argument becomes the placeholder in a
# suggested policy.
CAP = 4096

_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", re.A)
_SECRET_WORDS = frozenset({
    "key", "token", "secret", "password", "passwd", "pwd", "pass", "passphrase", "pw", "pat", "credential",
    "credentials", "cred", "creds", "auth", "bearer", "cookie", "session", "jwt", "sig", "signature", "salt",
    "apikey", "authorization"})
_QUERY_WORDS = frozenset({"code"})
_JOINED = ("apikey", "accesskey", "secretkey", "privatekey", "token", "secret", "password", "passwd")
_BENIGN_LAST = frozenset({
    "file", "path", "dir", "directory", "name", "id", "url", "uri", "type", "mode", "format", "endpoint", "host",
    "hostname", "sock", "socket", "limit", "stdin", "enabled", "disabled", "port", "count",
    "length", "size", "ttl", "timeout", "env", "var", "prefix", "flag", "version", "algorithm", "alg"})
_FLAG_LAST = frozenset({"header", "headers"})          # --api-key-header X-Key: the value names a header
_QTY_WORDS = frozenset({"max", "min", "limit", "count", "total", "num", "number", "size", "length", "len", "ttl",
                        "timeout", "expiry", "expires", "interval", "rate", "per", "budget", "window", "parallelism"})
_TRIVIAL = frozenset({"true", "false", "yes", "no", "on", "off", "none", "null", "nil", "default", "auto",
                      "enabled", "disabled", "0", "1", "-", "*"})
_PATHLIKE = re.compile(r"^(?:[A-Za-z]:[\\/]|~[\\/]|\.{1,2}[\\/]|/)\S*(?:[\\/][^\s\\/]+|\.[A-Za-z0-9]{1,5})$")
_PLACEHOLDERS = (
    re.compile(r"^\$\{[^}]*\}$"), re.compile(r"^\$\{\{.*\}\}$", re.S), re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^<[^>]*>$"), re.compile(r"^env:\S*$", re.I), re.compile(r"^%[^%\s]+%$"),
    re.compile(r"^\{\{.*\}\}$", re.S), re.compile(r"^\$\(.*\)$", re.S), re.compile(r"^op://\S*$", re.I),
    re.compile(r"^keychain:\S*$", re.I), re.compile(r"^__SET_AT_RUNTIME__$"),
)
_SCHEME_RE = re.compile(r"^(bearer|basic|token)\s+", re.I)
_P_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
_P_SIMPLE = (
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{17,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{4,2048}\.[A-Za-z0-9_-]{4,2048}\.[A-Za-z0-9_-]{0,2048}"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{8,}"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{20,}"),
    re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{20,}"),
    re.compile(r"(?<=hooks\.slack\.com/services/)[A-Za-z0-9/_-]{12,}"),
)
_KV = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z][A-Za-z0-9_.-]{0,63})(\s{0,3}[=:]\s{0,3})"
                 r"((?:(?:bearer|basic|token)\s+)?[^\s&;#\"',]{1,2048})", re.I)
_PORTLIKE = re.compile(r"^(\d{1,5}(-\d{1,5})?|[\d.]+:\d+(:\d+)?|\d+:\d+(/\w+)?)$", re.A)
_INTERP = frozenset({"python", "python3", "py", "node", "ruby", "perl", "php", "bun", "deno", "bash", "sh", "zsh", "dash",
                     "java", "dotnet"})
_NO_P_PROGS = frozenset({"docker", "podman", "npx", "npm", "pnpm", "yarn", "bunx", "bun", "uvx", "uv", "pipx"})
_ENV_TOKEN = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$", re.S)
_FLAG_RE = re.compile(r"^(-{1,2}[A-Za-z0-9][A-Za-z0-9_.-]{0,62})([=:]?)")
_CLEAN = re.compile(r"^[A-Za-z0-9_.-]{1,48}$")


def name_is_secret(name: str, query: bool = False, flag: bool = False) -> bool:
    """Does ``name`` (a flag, env, header or query parameter name) name a secret? Whole words only
    (``MAX_TOKENS``, ``TOKENIZERS_PARALLELISM``, ``keyboard``, ``monkey`` do not), and not when the last
    word says what it is (``..._FILE``, ``..._URL``, ``..._ID``, ``..._LIMIT``, ...)."""
    words = [w.lower() for w in _WORD_RE.findall(name[:128])]
    if not words or words[-1] in _BENIGN_LAST or any(w in _QTY_WORDS for w in words) \
            or (flag and words[-1] in _FLAG_LAST):
        return False
    secret = (_SECRET_WORDS | _QUERY_WORDS) if query else _SECRET_WORDS
    return any(w in secret or (len(w) > 5 and w.endswith(_JOINED)) for w in words)


def benign_value(v: str) -> bool:
    """A value that is obviously no secret: a flag word, ``true``, ``none``, a path."""
    s = v.strip()
    return len(s) <= CAP and (s.lower() in _TRIVIAL or bool(_PATHLIKE.match(s)))


def is_placeholder(value: str) -> bool:
    s = value.strip()
    if len(s) > CAP:
        return False
    if _SCHEME_RE.match(s):
        s = _SCHEME_RE.sub("", s, count=1).strip()
    return not s or any(rx.match(s) for rx in _PLACEHOLDERS)


def _label(name: str) -> str:
    """A name that goes into evidence: only a clean identifier, never free text."""
    return name if _CLEAN.match(name) and not mask_patterns(name)[1] else "name"


def mask_patterns(s: str, repl: str = "***") -> tuple[str, int]:
    """``s`` (at most ``CAP`` characters) with every value-pattern secret replaced by ``repl``, and
    the number of characters replaced."""
    n = 0

    def sub(m):
        nonlocal n
        n += len(m.group(0))
        return repl

    s = _P_PEM.sub(sub, s)
    for rx in _P_SIMPLE:
        s = rx.sub(sub, s)
    return s, n


_SCHEME_AT = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]{0,20}://")
_URL_HEAD = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*):(//)?")
_URL_END = re.compile(r"[\s\"'<>]")
_TOKEN_SEG = re.compile(r"^[A-Za-z0-9_-]{20,512}$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_HOSTLIKE = re.compile(r"^(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::\d*)?(?:[/?#]|$)")
_SSH_SCHEMES = frozenset({"ssh", "git", "git+ssh", "ssh+git", "svn+ssh"})


_TOKEN_SEG_SHORT = re.compile(r"^[A-Za-z0-9]{12,19}$")   # no separators: reads like an opaque token, not a words-and-hyphens name


def _path_secret(seg: str) -> bool:
    return bool(_TOKEN_SEG.match(seg) or _TOKEN_SEG_SHORT.match(seg)) and not _UUID.match(seg) and any(c.isdigit() for c in seg) \
        and any(c.isalpha() for c in seg)


def _mask_params(q: str, repl: str, hits: list, where: str) -> str:
    parts = re.split(r"([&;])", q)
    for k in range(0, len(parts), 2):
        name, eq, val = parts[k].partition("=")
        if eq and name_is_secret(unquote(name[:128]), True) and not is_placeholder(val) and not benign_value(val) \
                and val not in (repl, PLACEHOLDER):
            hits.append((f"{where} {_label(name)}", len(val)))
            parts[k] = f"{name}={repl}"
    return "".join(parts)


def mask_url(u: str, repl: str = "***") -> tuple[str, list[tuple[str, int]]]:
    """A URL with the userinfo (up to the LAST ``@`` before the host), secret-looking path segments and
    secret query/fragment parameters replaced. Never raises."""
    m = _URL_HEAD.match(u)
    if not m:
        return u, []
    scheme = m.group(1).lower()
    head, rest, hits = m.group(0), u[m.end():], []
    auth = ""
    if m.group(2):
        cut = [i for i in (rest.find(c) for c in "/?#\\") if i >= 0]
        seg_end = min(cut) if cut else len(rest)
        first = rest[:seg_end]
        ui_end = -1
        if "@" in first:
            ui_end = first.rfind("@")
        else:
            la = rest.rfind("@")
            if la > seg_end and ":" in first and not first.rsplit(":", 1)[1].isdigit() and _HOSTLIKE.match(rest[la + 1:]):
                ui_end = la
        if ui_end >= 0:
            ui = rest[:ui_end]
            _, colon, pw = ui.partition(":")
            if colon:
                secret = not is_placeholder(pw) and pw not in (repl, PLACEHOLDER)
            else:
                secret = not (is_placeholder(ui) or ui in (repl, PLACEHOLDER) or ui == "git" or scheme in _SSH_SCHEMES)
            if secret:
                hits.append(("url userinfo", len(ui)))
                ui = repl
            auth = ui + "@"
            rest = rest[ui_end + 1:]
        cut = [i for i in (rest.find(c) for c in "/?#") if i >= 0]
        i = min(cut) if cut else len(rest)
        auth, rest = auth + rest[:i], rest[i:]
    frag = ""
    if "#" in rest:
        rest, _, frag = rest.partition("#")
        frag = "#" + frag
    path, qm, query = rest.partition("?")
    segs = path.split("/")
    for k, sg in enumerate(segs):
        if sg != repl and _path_secret(sg):
            hits.append(("url path segment", len(sg)))
            segs[k] = repl
    path = "/".join(segs)
    if qm:
        query = _mask_params(query, repl, hits, "url query")
    if frag and "=" in frag:
        frag = "#" + _mask_params(frag[1:], repl, hits, "url fragment")
    return head + auth + path + qm + query + frag, hits


def mask_urls(t: str, repl: str = "***") -> tuple[str, list[tuple[str, int]]]:
    """Every ``scheme://...`` in ``t`` through ``mask_url``: the whole text when it starts with one,
    otherwise up to the next space or quote."""
    out, pos, hits = [], 0, []
    for m in _SCHEME_AT.finditer(t):
        if m.start() < pos:
            continue
        end = len(t)
        if m.start() > 0:
            e = _URL_END.search(t, m.end())
            end = e.start() if e else len(t)
        masked, h = mask_url(t[m.start():end], repl)
        out.append(t[pos:m.start()])
        out.append(masked)
        hits += h
        pos = end
    if not out:
        return t, hits
    out.append(t[pos:])
    return "".join(out), hits


def mask_kv(t: str, repl: str = "***") -> tuple[str, list[tuple[str, int]]]:
    """``Name: value`` / ``Name=value`` pairs with a secret-looking name (``Authorization: Bearer x``,
    ``Password=x;``, ``?token=x``) get the value replaced."""
    hits = []

    def sub(m):
        k, sep, v = m.groups()
        if v.startswith("//") or v in (repl, PLACEHOLDER) or not name_is_secret(k) or is_placeholder(v) or benign_value(v):
            return m.group(0)
        hits.append((f"text {_label(k)}", len(v)))
        return k + sep + repl

    return _KV.sub(sub, t), hits


def _windows(s: str):
    step = CAP - 512
    for i in range(0, len(s), step):
        yield s[i:i + CAP]
        if i + CAP >= len(s):
            break


def protect_text(s: str, repl: str = "***") -> tuple[str, list[tuple[str, int]]]:
    """``s`` with every secret recognised in free text replaced: URL parts, ``Name: value`` pairs,
    value patterns. ``hits``: ``(what, chars)``. A string longer than ``CAP`` is scanned in windows and
    comes back cut off (or entirely ``repl`` when something was found)."""
    if len(s) > CAP:
        hits = []
        for w in _windows(s):
            hits += protect_text(w, repl)[1]
        return (repl, hits) if hits else (s[:CAP] + "…", hits)
    t, hits = mask_urls(s, repl)
    t, h = mask_kv(t, repl)
    hits += h
    t, n = mask_patterns(t, repl)
    if n:
        hits.append(("value", n))
    return t, hits


def protect_free(s, repl: str = "***") -> str:
    """Foreign text (name, key, flag, evidence part) with every recognisable secret replaced; a text
    with blanks is read as a command line (``--token x``)."""
    s = s if isinstance(s, str) else str(s)
    if len(s) > CAP:
        s = s[:CAP]
    if re.search(r"\s", s):
        toks = s.split()
        if toks:
            masked, h = protect_argv(toks, prog_name(toks[0]), repl)
            if h:
                s = " ".join(masked)
    return protect_text(s, repl)[0]


def fsafe(s, limit: int | None = MAX_VALUE) -> str:
    """Foreign text for any output: secrets replaced first, then made safe for a terminal."""
    return esc(protect_free(s), limit)


def mask_text(s: str, repl: str = "***") -> tuple[str, int]:
    """``s`` with secrets replaced and the number of characters replaced."""
    t, hits = protect_text(s, repl)
    return t, sum(n for _, n in hits)


_SUBCMDS = frozenset({"dlx", "run", "exec", "tool", "x", "install", "create"})


_SHORT_SECRET = frozenset("ptksP")           # short flags that often carry a password, token, key or secret


def _invisible_det(ch: str) -> bool:
    cat = unicodedata.category(ch)
    return cat in ("Cc", "Cf", "Cs", "Zl", "Zp") or ch in _ESC_EXTRA or _is_vs(ord(ch)) or (cat == "Zs" and ch != " ")


def _det(a: str) -> str:
    """``a`` as flag detection reads it: control, format (bidi, zero width), separator and invisible characters
    removed, so a ``U+202E`` before ``--token`` does not hide the flag. Only for recognising; what is shown
    stays escaped (``esc``)."""
    if a.isascii() and a.isprintable():
        return a
    return "".join(ch for ch in a if not _invisible_det(ch))


_JSON_PAIR = re.compile(r"""["']([A-Za-z][A-Za-z0-9_.-]{0,63})["']\s*:\s*"""
                        r"""(?:"((?:[^"\\]|\\.){0,2048})"|'([^']{0,2048})'|([^\s,}\]{\["'][^\s,}\]]{0,2047}))""")
_JSON_FALSE = frozenset({"true", "false", "null", ""})


def json_secret(text: str) -> bool:
    """Is ``text`` (an argument that starts with ``{`` or ``[``) a JSON-like value in which a key with a
    secret-like name (``apiKey``, ``password``, ``client_secret``) has a value that is no placeholder? Such a
    value is masked as a whole: the keys of a structure cannot be told apart from its secrets one by one."""
    t = text.lstrip()
    if not t or t[0] not in "{[":
        return False
    for m in _JSON_PAIR.finditer(t[:CAP * 4]):
        val = next((g for g in m.groups()[1:] if g is not None), "")
        if name_is_secret(m.group(1)) and not (is_placeholder(val) or benign_value(val) or val.lower() in _JSON_FALSE):
            return True
    return False


def _p_applies(prog: str, after_target: bool) -> bool:
    """Is ``-p VALUE`` a password for this program? Package starters: only after the package (then it
    belongs to the server); interpreters: see ``_weak_p``; others: always."""
    if prog in _NO_P_PROGS:
        return after_target
    return True


def _secret_flag(flag: str, prog: str, after_target: bool = False) -> bool:
    name = flag.lstrip("-")
    if not flag.startswith("-") or not name:
        return False
    if len(name) == 1:
        return name in _SHORT_SECRET and flag == "-" + name and _p_applies(prog, after_target)
    return name_is_secret(name, flag=True)


def _tokenish(v: str) -> bool:
    return len(v) >= 8 and any(c.isdigit() for c in v) and any(c.isalpha() for c in v) \
        or len(v) >= 8 and any(c.islower() for c in v) and any(c.isupper() for c in v)


def _weak_p(flag: str, prog: str, after_target: bool, val: str) -> bool:
    """``-p VALUE`` behind the script of an interpreter is most likely the script's own option
    (``python -m server -p myproj``): only a value that looks like a secret counts. The same holds for
    the other short flags (``-t``, ``-k``, ``-s``, ``-P``) of an interpreter, in front of the script too
    (``python -s -m server``), and for a short flag whose value is a number (``-t 30``) or a port."""
    if flag == "-p":
        return prog in _INTERP and after_target and not _tokenish(val)
    if flag in ("-t", "-k", "-s", "-P"):
        return (prog in _INTERP and not _tokenish(val)) or bool(_PORTLIKE.match(val) or _NUMLIKE.match(val))
    return False


def _glued_secret(val: str) -> bool:
    """The value of ``-pVALUE`` (no blank): attached values are rarely a script's own option, so even a
    short all-caps or digit-bearing word counts."""
    return len(val) >= 6 and (any(c.isdigit() for c in val) or any(c.isupper() for c in val))


def protect_argv(argv: list[str], prog: str, repl: str = "***", ncmd: int = 1) -> tuple[list[str], list[tuple[str, int]]]:
    """``argv`` with secrets replaced by ``repl``, and the places they were found as
    ``(where, chars)``. The first ``ncmd`` items are the command, the rest the arguments.

    Flags are recognised on a copy without invisible characters (``_det``): a bidi mark in front of
    ``--token`` does not hide it. JSON-like arguments (``{...}``, ``[...]``) with a secret-like key are masked
    whole (``json_secret``). The short flags ``-p -t -k -s -P`` count as secret flags (see ``_weak_p`` for the
    exceptions: ports, numbers, interpreters). This is a heuristic: a secret in a form nobody thought of stays."""
    out = list(argv)
    hits: list[tuple[str, int]] = []
    skip, seen = -1, False
    for i, a0 in enumerate(argv):
        a = _det(a0)
        after_target = seen
        if i >= 1 and not a.startswith("-") and a not in _SUBCMDS:
            seen = True
        if i == skip:
            continue
        where = "command" if i < ncmd else f"args[{i - ncmd}]"
        if a.startswith("-p") and len(a) > 2 and not a.startswith("--") and _p_applies(prog, after_target) \
                and not (re.fullmatch(r"[a-z][a-z_-]*", a[1:]) and name_is_secret(a[1:])):    # -password X (Go style)
            val = a[2:]
            if not (is_placeholder(val) or benign_value(val) or _PORTLIKE.match(val) or val in (repl, PLACEHOLDER)
                    or (_weak_p("-p", prog, after_target, val) and not _glued_secret(val))):
                out[i] = "-p" + repl
                hits.append((f"{where} (p)", len(val)))
                continue
        glued = a[:2] in ("-t", "-k", "-s", "-P") and len(a) > 2 and not a.startswith("--") and a[2] not in "=:" \
            and _p_applies(prog, after_target) and a[1:] not in ("tcp", "udp")
        if glued:
            val = a[2:]
            if _tokenish(val) and not (is_placeholder(val) or benign_value(val) or val in (repl, PLACEHOLDER)):
                out[i] = a[:2] + repl
                hits.append((f"{where} ({a[1]})", len(val)))
                continue
        fm = _FLAG_RE.match(a) if a.startswith("-") and len(a) > 1 else None
        if fm:
            flag, sep = fm.group(1), fm.group(2)
            val = a[fm.end():]
            if sep and _secret_flag(flag, prog, after_target):
                if not (is_placeholder(val) or benign_value(val) or val in (repl, PLACEHOLDER)
                        or _weak_p(flag, prog, after_target, val)):
                    out[i] = flag + sep + repl
                    hits.append((f"{where} ({_label(flag.lstrip('-'))})", len(val)))
                    continue
            elif sep and json_secret(val):
                out[i] = flag + sep + repl
                hits.append((f"{where} (json)", len(val)))
                continue
            elif not sep and _secret_flag(flag, prog, after_target) and i + 1 < len(argv):
                nxt = _det(argv[i + 1])
                if not nxt.startswith("-") and not is_placeholder(nxt) and not benign_value(nxt) \
                        and not (flag == "-p" and _PORTLIKE.match(nxt)) and not _weak_p(flag, prog, after_target, nxt):
                    out[i + 1] = repl
                    hits.append((f"args[{i - ncmd + 1}] (after {_label(flag.lstrip('-'))})", len(nxt)))
                    skip = i + 1
                    continue
        if a[:1] in ("{", "[") and json_secret(a):
            out[i] = repl
            hits.append((f"{where} (json)", len(a)))
            continue
        if not a.startswith("-"):
            m = _ENV_TOKEN.match(a) if len(a) <= CAP else None
            if m and name_is_secret(m.group(1)) and not (is_placeholder(m.group(2)) or benign_value(m.group(2))
                                                          or m.group(2) in (repl, PLACEHOLDER)):
                out[i] = m.group(1) + "=" + repl
                hits.append((f"{where} ({_label(m.group(1))})", len(m.group(2))))
                continue
        masked, h = protect_text(a, repl)
        if len(a) > CAP:
            out[i] = repl if repl == PLACEHOLDER else masked
        elif h:
            out[i] = masked
        if h:
            hits.append((where, sum(n for _, n in h)))
    return out, hits


def policy_token(a: str) -> bool:
    """An argument that looks like a bare token (long, base64-ish, mixed): suggested policies never
    copy those."""
    return 24 <= len(a) <= CAP and "/" not in a and bool(re.fullmatch(r"[A-Za-z0-9_+=-]+", a)) \
        and any(c.isdigit() for c in a) and any(c.isalpha() for c in a) \
        and ((any(c.islower() for c in a) and any(c.isupper() for c in a)) or len(a) >= 32)


def protect_mapping(items, label: str) -> list[tuple[str, int]]:
    """Secrets in ``env`` or ``headers`` (an iterable of ``(name, value)`` pairs)."""
    hits = []
    for k, v in items:
        v = str(v)
        if name_is_secret(k) and not (is_placeholder(v) or benign_value(v)):
            hits.append((f"{label} {fsafe(k)}", len(v)))
        else:
            n = sum(c for _, c in protect_text(v)[1])
            if n:
                hits.append((f"{label} {fsafe(k)}", n))
    return hits


def protect_url(url: str, repl: str = "***") -> tuple[str, list[tuple[str, int]]]:
    masked, hits = protect_text(url, repl)
    return masked, [("url" if h[0] == "value" or h[0].startswith("text") else h[0], h[1]) for h in hits]


# ----------------------------------------------------------------------------- command analysis
def prog_name(p: str) -> str:
    b = re.split(r"[\\/]", p)[-1].lower()
    for ext in (".cmd", ".exe", ".bat"):
        if b.endswith(ext):
            return b[: -len(ext)]
    return b


_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PATH_START = re.compile(r"^(?:[A-Za-z]:[\\/]|[\\/]|~|\.{1,2}[\\/])")
_OPT_AFTER_BLANK = re.compile(r"\s+(?=-)")


def split_command(c: str) -> list[str]:
    """A ``command`` that is a whole command line (``node server.js --token x``) as tokens; a plain
    program (or a path, possibly with blanks) stays one item."""
    if len(c) > CAP or not re.search(r"\s", c):
        return [c]
    if _PATH_START.match(c) or c.startswith("~"):
        m = _OPT_AFTER_BLANK.search(c)
        if m is None:
            return [c]
        return [c[:m.start()]] + c[m.end():].split()
    try:
        toks = shlex.split(c)
    except ValueError:
        toks = c.split()
    return toks or [c]


def expand(cmd: list[str]) -> list[str]:
    return split_command(cmd[0]) + list(cmd[1:]) if cmd else []


def _skip_opts(argv: list[str], i: int, short: frozenset, long: frozenset) -> int:
    """Index of the first operand after the options of a wrapper program; ``short``/``long`` name
    the options that take a value (``-u root``, ``-uroot``, ``--user root``, ``--user=root``)."""
    n = len(argv)
    while i < n:
        a = argv[i]
        if a == "--":
            return i + 1
        if not a.startswith("-") or a == "-":
            return i
        i += 1
        if a.startswith("--"):
            if "=" not in a and a in long:
                i += 1
            continue
        for k in range(1, len(a)):
            if a[k] in short:
                if k + 1 == len(a):
                    i += 1
                break
    return min(i, n)


def _lex(s: str) -> list[str]:
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()


_SUDO = (frozenset("ugCDhprtUTR"), frozenset({"--user", "--group", "--close-from", "--chdir", "--host", "--prompt",
                                               "--role", "--type", "--other-user", "--command-timeout", "--chroot"}))
_PRIV = {"sudo": _SUDO, "doas": (frozenset("uC"), frozenset()), "pkexec": (frozenset("u"), frozenset({"--user"})),
         "gsudo": (frozenset("iu"), frozenset({"--integrity", "--user", "--loglevel"}))}
_WRAP = {
    "nice": (frozenset("n"), frozenset({"--adjustment"}), 0), "nohup": (frozenset(), frozenset(), 0),
    "timeout": (frozenset("sk"), frozenset({"--signal", "--kill-after"}), 1),
    "time": (frozenset("fo"), frozenset({"--format", "--output"}), 0), "exec": (frozenset("a"), frozenset(), 0),
    "command": (frozenset(), frozenset(), 0), "setsid": (frozenset(), frozenset(), 0),
    "stdbuf": (frozenset("ioe"), frozenset({"--input", "--output", "--error"}), 0),
    "xargs": (frozenset("nILPdsEa"), frozenset({"--max-args", "--max-lines", "--max-procs", "--delimiter", "--max-chars",
                                                "--eof", "--arg-file"}), 0),
    "ionice": (frozenset("cnpPt"), frozenset({"--class", "--classdata", "--pid", "--pgid", "--uid"}), 0),
}


def _env_skip(cur: list[str], i: int) -> tuple[int, list[str]]:
    """Options of ``env`` after ``cur[i]``: ``(next index, tokens from -S/--split-string)``."""
    extra: list[str] = []
    n = len(cur)
    while i < n:
        a = cur[i]
        if a == "--":
            return i + 1, extra
        if _ENV_ASSIGN.match(a):
            i += 1
            continue
        if not a.startswith("-") or a == "-":
            break
        i += 1
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            if name == "--split-string":
                if not eq and i < n:
                    val, i = cur[i], i + 1
                extra += _lex(val)
            elif not eq and name in ("--unset", "--chdir", "--path"):
                i += 1
            continue
        for k in range(1, len(a)):
            c = a[k]
            if c in "SuCP":
                val = a[k + 1:]
                if not val and i < n:
                    val, i = cur[i], i + 1
                if c == "S":
                    extra += _lex(val)
                break
    return min(i, n), extra


def resolve(argv: list[str]) -> tuple[list[str], list[str]]:
    """Strip ``sudo``/``doas``/``pkexec``/``gsudo``/``su``/``runas`` and ``env``/``nice``/``nohup``/``timeout``/``time``/
    ``exec``/``command``/``stdbuf``/``setsid``/``xargs`` prefixes: ``(rest, prefixes)``; ``rest[0]`` is the
    program, ``prefixes`` the privilege wrappers that were passed."""
    cur, prefixes = list(argv), []
    for _ in range(64):
        if not cur:
            break
        p = prog_name(cur[0])
        if p in _PRIV:
            prefixes.append(p)
            i = _skip_opts(cur, 1, *_PRIV[p])
            while i < len(cur) and _ENV_ASSIGN.match(cur[i]):
                i += 1
            cur = cur[i:]
        elif p == "su":
            prefixes.append(p)
            cmd = None
            for k, a in enumerate(cur[1:], 1):
                if a in ("-c", "--command") and k + 1 < len(cur):
                    cmd = cur[k + 1]
                elif a.startswith("--command="):
                    cmd = a.partition("=")[2]
                elif a.startswith("-c") and len(a) > 2 and not a.startswith("--"):
                    cmd = a[2:]
            cur = _lex(cmd) if cmd else []
        elif p == "runas":
            prefixes.append(p)
            ops = [a for a in cur[1:] if not a.startswith("/")]
            cur = _lex(ops[0]) if ops else []
        elif p == "env":
            i, extra = _env_skip(cur, 1)
            cur = extra + cur[i:]
            while cur and _ENV_ASSIGN.match(cur[0]):
                cur = cur[1:]
        elif p in _WRAP:
            short, long, pos = _WRAP[p]
            if p == "command" and any(a in ("-v", "-V") for a in cur[1:3]):
                cur = []
                break
            i = _skip_opts(cur, 1, short, long)
            cur = cur[min(i + pos, len(cur)):]
        else:
            break
    return cur, prefixes


def norm_key(rest: list[str]) -> tuple[str, ...]:
    return (prog_name(rest[0]),) + tuple(rest[1:]) if rest else ()


_NPM_EXACT = re.compile(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$", re.A)
_PY_EXACT = re.compile(r"^\d+(?:\.\d+)*(?:[-_.]?(?:a|b|rc|alpha|beta|c|pre|preview|post|rev|r|dev)[-_.]?\d*)*(?:\+[A-Za-z0-9.]+)?$", re.A)
_LOCAL = re.compile(r"^(?:[./~\\]|file:|[A-Za-z]:[\\/])")
_GIT_REV = re.compile(r"@(?:[0-9a-f]{40}|[0-9a-f]{64})(?:#.*)?$")
_DENO_VER = re.compile(r"@v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?(?=/|$)", re.A)


def npm_pinned(spec: str) -> bool | None:
    s = spec.strip()
    if not s or _LOCAL.match(s):
        return None
    if s.startswith(("git+", "github:", "gitlab:", "bitbucket:", "http://", "https://", "git://")) \
            or re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s, re.A):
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
        return bool(_GIT_REV.search(s))
    s = re.sub(r"\[[^\]]*\]", "", s).split(";")[0].strip()
    m = re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*\s*(===|==|@)\s*(\S+)$", s)
    if not m:
        return False
    ver = m.group(2)
    if m.group(1) == "@":
        if ver.startswith(("git+", "http://", "https://")):
            return bool(_GIT_REV.search(ver))
        ver = ver.lstrip("v")
    return bool(_PY_EXACT.match(ver))


def deno_pinned(spec: str) -> bool:
    """A version in the path of the module (not in the query, the fragment or the userinfo)."""
    u = spec.split("#", 1)[0].split("?", 1)[0]
    m = re.match(r"^https?://[^/]*(.*)$", u, re.S)
    return bool(_DENO_VER.search(m.group(1) if m else u))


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
                if not deno_pinned(a):
                    out.append(("P001", "high", f"deno run: {a}", "spec"))
    return out


_D_VALUED_LONG = frozenset({
    "--add-host", "--annotation", "--arch", "--attach", "--authfile", "--blkio-weight", "--blkio-weight-device",
    "--cap-add", "--cap-drop", "--cgroup-conf", "--cgroup-parent", "--cgroups", "--cgroupns", "--chrootdirs", "--cidfile",
    "--conmon-pidfile", "--cpu-count", "--cpu-percent", "--cpu-period", "--cpu-quota", "--cpu-rt-period",
    "--cpu-rt-runtime", "--cpu-shares", "--cpus", "--cpuset-cpus", "--cpuset-mems", "--creds", "--decryption-key",
    "--detach-keys", "--device", "--device-cgroup-rule", "--device-read-bps", "--device-read-iops", "--device-write-bps",
    "--device-write-iops", "--dns", "--dns-option", "--dns-search", "--domainname", "--entrypoint", "--env", "--env-file",
    "--env-host", "--expose", "--gidmap", "--gpus", "--group-add", "--group-entry", "--health-cmd", "--health-interval",
    "--health-log-destination", "--health-max-log-count", "--health-max-log-size", "--health-on-failure",
    "--health-retries", "--health-start-interval", "--health-start-period", "--health-startup-cmd",
    "--health-startup-interval", "--health-startup-retries", "--health-startup-success", "--health-startup-timeout",
    "--health-timeout", "--hooks-dir", "--hostname", "--hostuser", "--image-volume", "--init-path", "--ip", "--ip6",
    "--ipc", "--isolation", "--kernel-memory", "--label", "--label-file", "--link", "--link-local-ip", "--log-driver",
    "--log-opt", "--mac-address", "--memory", "--memory-reservation", "--memory-swap", "--memory-swappiness", "--mount",
    "--name", "--net", "--network", "--network-alias", "--oom-score-adj", "--os", "--passwd-entry",
    "--personality", "--pid", "--pidfile", "--pids-limit", "--platform", "--pod", "--pod-id-file", "--preserve-fd",
    "--preserve-fds", "--publish", "--pull", "--requires", "--restart", "--retry", "--retry-delay", "--runtime",
    "--sdnotify", "--seccomp-policy", "--secret", "--security-opt", "--shm-size", "--stop-signal", "--stop-timeout",
    "--storage-opt", "--subgidname", "--subuidname", "--sysctl", "--timeout", "--tmpfs", "--tz", "--uidmap", "--ulimit",
    "--umask", "--unsetenv", "--user", "--userns", "--uts", "--variant", "--volume", "--volumes-from", "--workdir"})
_D_BOOL_LONG = frozenset({
    "--rm", "--init", "--interactive", "--tty", "--detach", "--privileged", "--read-only", "--read-only-tmpfs",
    "--sig-proxy", "--oom-kill-disable", "--no-healthcheck", "--publish-all", "--quiet", "--disable-content-trust",
    "--help", "--no-hosts", "--replace", "--rootfs", "--passwd", "--debug", "--tls", "--tlsverify", "--unsetenv-all",
    "--remote", "--no-hostname", "--no-trunc"})
_D_VALUED_SHORT = frozenset("acehlmpuvw")
_NUMLIKE = re.compile(r"^(?:[+-]?\d+(?:\.\d+)?[A-Za-z]{0,3}|(?:\d+[a-z]+)+)$", re.A)


def _d_option(args: list[str], j: int, opts: list, state: dict) -> int:
    """Parse the option at ``args[j]`` into ``opts``; the index after it. ``state['amb']`` is set when an
    unknown option may or may not take the next word as its value."""
    n, a = len(args), args[j]
    if a.startswith("--"):
        name, eq, val = a.partition("=")
        if eq:
            opts.append((name, val))
        elif name in _D_VALUED_LONG:
            opts.append((name, args[j + 1] if j + 1 < n else None))
            j += 1
        elif name in _D_BOOL_LONG:
            opts.append((name, None))
        else:
            nxt = args[j + 1] if j + 1 < n else None
            if nxt is None or (nxt.startswith("-") and not _NUMLIKE.match(nxt)):
                opts.append((name, None))
            elif _NUMLIKE.match(nxt):
                opts.append((name, nxt))
                j += 1
            else:                                    # unknown option, a plain word follows: value or image?
                state["amb"] = True
                state.setdefault("alt", nxt)
                opts.append((name, nxt))
                j += 1
        return j + 1
    for k in range(1, len(a)):
        c = a[k]
        if c in _D_VALUED_SHORT:
            val = a[k + 1:].lstrip("=")
            if val:
                opts.append(("-" + c, val))
            else:
                opts.append(("-" + c, args[j + 1] if j + 1 < n else None))
                j += 1
            return j + 1
    opts.append((a, None))
    return j + 1


def docker_run(args: list[str]):
    """``(options, image, extra)`` of a ``docker/podman run`` command line, or None. ``extra`` holds the
    options found behind the image candidate when an unknown option made the image position unclear
    (they are evaluated as well: P007 is never lost)."""
    n, j = len(args), 0
    while j < n and args[j].startswith("-"):
        j += 2 if args[j] in ("--context", "-c", "--config", "-H", "--host", "--log-level", "-l") else 1
    if j < n and args[j] == "container":
        j += 1
    if j >= n or args[j] != "run":
        return None
    j += 1
    opts, image, state = [], None, {}
    while j < n:
        a = args[j]
        if a == "--":
            image = args[j + 1] if j + 1 < n else None
            j += 2
            break
        if a.startswith("-") and len(a) > 1:
            j = _d_option(args, j, opts, state)
        else:
            image = a
            j += 1
            break
    extra: list = []
    if state.get("amb"):
        if image is None:
            image = state["alt"]
        while j < n:
            if args[j].startswith("-") and len(args[j]) > 1:
                j = _d_option(args, j, extra, state)
            else:
                j += 1
    return opts, image, extra


def _home_src(src: str, home: str) -> bool:
    if src in ("~", "$HOME", "${HOME}", "%USERPROFILE%") or src.startswith(("~/", "~\\", "$HOME/", "${HOME}/", "$HOME\\")):
        return True
    h = home.rstrip("/\\")
    return bool(h) and src.rstrip("/\\") == h


_SENSITIVE_DIRS = frozenset({"/", "/etc", "/root", "/Users", "/home", "/proc", "/sys", "/dev", "/var"})
_HOME_DIR = re.compile(r"^/(?:Users|home)/[^/]+$")
_RISKY_CAPS = frozenset({"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "NET_ADMIN"})
_HOST_NS = {"--pid": "PID", "--ipc": "IPC", "--uts": "UTS", "--userns": "user", "--cgroupns": "cgroup"}


def _norm_src(src: str) -> str:
    s = src.strip()
    if s.startswith("/"):
        return posixpath.normpath("/" + s.lstrip("/"))
    return s


def _vol_src(v: str) -> str:
    if re.match(r"^[A-Za-z]:[\\/]", v):
        return v[:2] + v[2:].split(":")[0]
    return v.split(":")[0]


def _mount_fields(v: str) -> dict:
    try:
        parts = next(csv.reader([v]), [])
    except csv.Error:
        parts = v.split(",")
    return {k.strip().lower(): val for k, _, val in (p.partition("=") for p in parts)}


def docker_risks(opts, home: str) -> list[str]:
    risks = []

    def mount(src: str):
        s = _norm_src(src)
        if s == "/":
            risks.append("mounts the host root")
        elif s in _SENSITIVE_DIRS or _HOME_DIR.match(s):
            risks.append(f"mounts a sensitive host directory ({esc(s)})")
        if posixpath.basename(s.replace("\\", "/")) in ("docker.sock", "podman.sock", "docker_engine"):
            risks.append("mounts the Docker socket")
        if _home_src(src.strip(), home):
            risks.append("mounts the home directory")

    for flag, val in opts:
        v = (val or "").strip()
        if flag == "--privileged" and v.lower() != "false":
            risks.append("--privileged")
        elif flag in ("--network", "--net") and v.lower() == "host":
            risks.append("host network")
        elif flag in _HOST_NS and v.lower() == "host":
            risks.append(f"host {_HOST_NS[flag]} namespace")
        elif flag == "--cap-add":
            for cap in v.upper().split(","):
                cap = cap.strip().removeprefix("CAP_")
                if cap in _RISKY_CAPS:
                    risks.append(f"--cap-add {cap}")
        elif flag in ("-v", "--volume"):
            mount(_vol_src(v))
        elif flag == "--mount":
            kv = _mount_fields(v)
            mount(kv.get("source", kv.get("src", "")))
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
_DL = re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest)\b", re.I)
_SH_HEAD = re.compile(r"\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b", re.I)
_IEX_HEAD = re.compile(r"\s*(?:iex|invoke-expression)\b", re.I)
_SHELL_VALUED = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})
_PS_VALUED = ("executionpolicy", "windowstyle", "inputformat", "outputformat", "version", "configurationname",
              "psconsolefile", "workingdirectory", "settingsfile", "custompipename")


def pipe_shell(a: str) -> bool:
    """A download piped into a shell (``curl x | sh``, ``... | iex``). One pass over the pipe-separated
    parts: linear, whatever the string looks like."""
    if "|" not in a:
        return False
    segs = a.split("|")
    for k in range(1, len(segs)):
        if _IEX_HEAD.match(segs[k]) or (_SH_HEAD.match(segs[k]) and _DL.search(segs[k - 1])):
            return True
    return False


def shell_flag(prog: str, args: list[str]) -> str | None:
    """The option that makes a shell run a command string. Only the options before the first operand
    count (``bash start.sh -c config.yaml`` passes ``-c`` to the script)."""
    if prog in _SHELLS:
        i = 0
        while i < len(args):
            a = args[i]
            if a == "--":
                break
            if a in _SHELL_VALUED:
                i += 2
                continue
            if a[:1] in ("-", "+") and len(a) > 1:
                if re.match(r"^-[A-Za-z]*c[A-Za-z]*$", a):
                    return a if len(a) <= 8 else "-c"
                i += 1
                continue
            break
        return None
    if prog == "cmd":
        for a in args:
            low = a.lower()
            if low in ("/c", "/k"):
                return low
            if not a.startswith(("/", "-")):
                break
        return None
    if prog in ("powershell", "pwsh"):
        i = 0
        while i < len(args):
            low = args[i].lower()
            if not (low.startswith("-") and len(low) > 1):
                break
            x = low[1:]
            if "command".startswith(x) or "encodedcommand".startswith(x):
                return "-" + x
            if "file".startswith(x):
                break
            i += 2 if any(name.startswith(x) for name in _PS_VALUED) else 1
    return None


_UNSAFE_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/tmp/")
_MAC_TEMP = re.compile(r"^(?:/private)?/var/folders/[^/]+/[^/]+/T(?:/|$)")
_WIN_TEMP = re.compile(r"^[a-z]:/(?:users/[^/]+/appdata/local/temp|windows/temp|temp|tmp)(?:/|$)")


def unsafe_location(path: str, home: str) -> str | None:
    if not path:
        return None
    flat = path.replace("\\", "/")
    npath = path
    if flat.startswith("/"):
        npath = posixpath.normpath("/" + flat.lstrip("/"))
        for pre in _UNSAFE_PREFIXES:
            if (npath + "/").startswith(pre):
                return f"in {pre}"
        if _MAC_TEMP.match(npath):
            return "in a temporary directory"
    low = flat.lower()
    if re.match(r"^[a-z]:/", low):
        low = low[:2] + posixpath.normpath(low[2:])
        if _WIN_TEMP.match(low):
            return "in a temporary directory"
    elif flat.startswith("/"):
        low = npath.lower()
    if re.match(r"^(%temp%|%tmp%|%localappdata%/temp|\$tmpdir|\$\{tmpdir\})", low):
        return "in a temporary directory"
    if low.startswith("~/downloads/") or "/downloads/" in low:
        return "in a Downloads directory"
    absolute = path.startswith(("/", "\\\\")) or bool(re.match(r"^[A-Za-z]:[\\/]", path))
    if not absolute and not path.startswith(("~", "%", "$")) and ("/" in path or "\\" in path):
        return "relative path"
    if flat.startswith("/"):
        try:
            if os.stat(npath).st_mode & statmod.S_IWOTH:
                return "file is world-writable"
            if os.stat(os.path.dirname(npath) or "/").st_mode & statmod.S_IWOTH:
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
    server: str = ""                # already made safe (secrets replaced, escaped): output as is

    def key(self):
        return (self.cfg, self.server, self.id, self.evidence)


@dataclass
class Entry:
    cfg: str
    client: str
    name: str
    scope: str
    kind: str                       # stdio | remote
    sname: str = ""                 # the name as it may be shown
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
    """``(lists, problems, notes)``; each list is ``(scope, key, value)``. ``notes``: the file has no list
    under this client's key but one under another client's key (the servers there are NOT evaluated)."""
    lists, problems, notes = [], [], []
    if not isinstance(data, _D):
        return lists, ["top level is not an object"], notes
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
    if not lists:
        for other in ("mcpServers", "servers"):
            if other in keys:
                continue
            for key, val in data.pairs:
                if key == other and isinstance(val, _D):
                    notes.append(f"server list not found under {keys[0]}, found under {other}")
    return lists, problems, notes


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
    """``a`` the start from a client configuration, ``b`` the one from the policy: only the policy may
    hold the placeholder (a client configuration that spells it matches nothing)."""
    return len(a) == len(b) and all(_tokens_match(y, x) for x, y in zip(a, b))


# Names under which a client configuration may start the gateway. The legacy names are the ones of the
# upstream project; existing user configurations still carry them, so they are recognised too.
_GATEWAY_PROGS = ("mcpwarden-gate", "mcpgate")
_GATEWAY_MODULES = ("mcpwarden_gate", "mcpgate")


def is_gateway(prog: str, args: list[str]) -> bool:
    """``mcpwarden-gate run ...`` or ``python -m mcpwarden_gate run ...`` (after interpreter options without a
    value); also the legacy ``mcpgate run ...`` and ``python -m mcpgate run ...``."""
    if prog in _GATEWAY_PROGS:
        return args[:1] == ["run"]
    if re.match(r"^(python|py)[\d.]*$", prog, re.A):
        i = 0
        while i < len(args) and re.fullmatch(r"-[uBOsSEIqvbdRP]+", args[i]):
            i += 1
        return args[i:i + 3] in [["-m", m, "run"] for m in _GATEWAY_MODULES]
    return False


def _whatwg(u: str) -> str:
    """``u`` as a WHATWG URL parser (browsers, Node, Electron) reads it: leading/trailing control
    characters and blanks removed, tab and line breaks dropped, ``\\`` a slash for the web schemes."""
    u = u.strip("".join(map(chr, range(33))))
    u = re.sub(r"[\t\r\n]", "", u)
    m = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):", u)
    if m and m.group(1).lower() in ("http", "https", "ws", "wss"):
        u = u.replace("\\", "/")
    return u


def _analyze(ent: Entry, f: dict, ctx: _Ctx) -> list[Finding]:
    out: list[Finding] = []

    def add(fid, sev, detail, evidence):
        out.append(Finding(fid, sev, RULES[fid][1], detail, evidence, ent.cfg, ent.client, ent.sname))

    hits: list[tuple[str, int]] = []
    argv = None
    prog = ""
    rest: list[str] = []
    prefixes: list[str] = []
    if f["command"] is not None:
        toks = split_command(f["command"])
        ncmd = len(toks)
        argv = toks + f["args"]
        rest, prefixes = resolve(argv)
        prog = prog_name(rest[0]) if rest else ""
        masked, h = protect_argv(argv, prog, "***", ncmd)
        pol, _ = protect_argv(argv, prog, PLACEHOLDER, ncmd)
        pol = [PLACEHOLDER if (i >= ncmd and policy_token(a)) else a for i, a in enumerate(pol)]

        def joined(parts):
            return f["command"] if parts[:ncmd] == toks else " ".join(parts[:ncmd])

        hits += h
        ent.argv = argv
        ent.masked_cmd = [joined(masked)] + masked[ncmd:]
        ent.policy_cmd = [joined(pol)] + pol[ncmd:]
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

    m = fsafe

    if argv is not None:
        _stdio_checks(ent, rest, prog, prefixes, ctx, add, m, f)
    if f["url"] is not None:
        try:
            sp = urlsplit(f["url"])
            wp = urlsplit(_whatwg(f["url"]))
            scheme, host, whost = sp.scheme.lower(), sp.hostname or "", wp.hostname or ""
        except ValueError:
            return out + [Finding("S002", "medium", RULES["S002"][1], "The entry is reported but not evaluated.",
                                  "url cannot be parsed", ent.cfg, ent.client, ent.sname)]
        if scheme in ("http", "ws"):
            if not (_is_loopback(host) and _is_loopback(whost)):
                shown = whost if not _is_loopback(whost) else host
                add("P005", "high", "The server is reached without transport encryption and bypasses the stdio gateway.",
                    f"scheme {scheme}, host {fsafe(shown)}")
        elif scheme in ("https", "wss"):
            add("P005", "info", "The remote server bypasses the stdio gateway; HTTP upstreams are supported from B1 on.",
                f"scheme {scheme}, host {fsafe(host)}")
        else:
            out.append(Finding("S002", "medium", RULES["S002"][1], "The entry is reported but not evaluated.",
                               "unsupported URL scheme", ent.cfg, ent.client, ent.sname))
    return out


_SCRIPT_PROGS = _INTERP | {"npx", "bunx", "uvx", "pipx", "uv", "pnpm", "yarn", "npm"}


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
            opts, image, extra = parsed
            if image is not None:
                res = docker_image_finding(image)
                if res:
                    sev, why = res
                    add("P001", sev, "The container image is resolved at start time. Pin it by digest (@sha256:...).",
                        f"{prog} run: {m(image)} ({why})")
            for risk in docker_risks(opts + extra, ctx.home):
                add("P007", "high", "The container gets access to the host beyond what a tool server needs.", f"{prog} run {risk}")
    flag = shell_flag(prog, args)
    if flag:
        add("P004", "high", "The server is started through a shell command string, which hides what actually runs.",
            f"{prog} {flag}")
    for i, a in enumerate(rest):
        if pipe_shell(a):
            add("P004", "high", "A downloaded script is piped into a shell.", f"args[{max(i - 1, 0)}] pipes a download into a shell")
    why = unsafe_location(rest[0], ctx.home)
    if why:
        add("P006", "medium", "The program is started from a place others can write to or that depends on the working directory.",
            f"program {m(rest[0])}: {why}")
    elif prog in _SCRIPT_PROGS:
        for a in args:
            if a.startswith("-"):
                continue
            if "/" in a or "\\" in a:
                w = unsafe_location(a, ctx.home)
                if w and w != "relative path":
                    add("P006", "medium", "The script or package is started from a place others can write to.", f"script {m(a)}: {w}")
            break
    gateway = is_gateway(prog, args)
    if not gateway:
        add("P008", "info", "The server is not protected by the gateway.", f"program {m(rest[0])}")
    if ctx.policy is not None and not gateway:
        key = norm_key(rest)
        match = [n for n, cmd in ctx.policy_cmds if cmd and _starts_equal(key, norm_key(resolve(expand(cmd))[0]))]
        if not match:
            add("P009", "medium", "The server is configured in the client but absent from the policy (compared by start command).",
                "no policy server with this start command")
        elif not any(n in ctx.allowed_servers for n in match):
            add("P010", "medium", "The policy lists the server but no profile allows any of its tools.",
                f"policy server {fsafe(match[0])}: no tool in any profile")


def _cost(raw) -> int:
    """Work units of one server entry (items to examine)."""
    if not isinstance(raw, _D):
        return 1
    n = 1
    for k in ("args", "env", "headers"):
        v = raw.get(k)
        if isinstance(v, (list, dict)):
            n += len(v)
    return n


def _process_entry(cfg, client, scope, name, raw, ctx, res: Result) -> None:
    """Evaluate one server entry; appends to ``res``."""
    sname = fsafe(name)
    sc = f" (project {fsafe(scope)})" if scope else ""

    def s002(why):
        res.findings.append(Finding("S002", "medium", RULES["S002"][1],
                                    "The entry is reported but not evaluated." + sc, why, cfg, client, sname))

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
        ent = Entry(cfg, client, name, scope, "stdio" if fields["command"] is not None else "remote", sname=sname)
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
            "config": cfg, "client": client, "name": sname, "kind": ent.kind,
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
            res.findings.append(Finding("S001", "high", RULES["S001"][1],
                                        "This path was not checked.", reason, path, client, ""))
            res.configs.append({"path": path, "client": client, "status": status, "servers": 0})
            continue
        lists, problems, notes = _server_lists(data, client)
        status = "invalid" if problems else "ok"
        for pr in problems:
            res.findings.append(Finding("S001", "high", RULES["S001"][1], "This path was not checked.", pr, path, client, ""))
        for note in notes:
            status = "invalid"
            res.findings.append(Finding("S001", "medium", RULES["S001"][1],
                                        "This path was not checked: the list sits under the key of another client "
                                        "(wrong --client or wrong file?).", note, path, client, ""))
        entries = []
        for scope, key, val in lists:
            if not isinstance(val, _D):
                status = "invalid"
                res.findings.append(Finding("S001", "high", RULES["S001"][1], "This path was not (fully) checked.",
                                            f"server list {esc(key)} is not an object", path, client, ""))
                continue
            entries += [(scope, n, v) for n, v in val.pairs]
        total = len(entries)
        work, done = 0, 0
        for scope, n, v in entries[:MAX_SERVERS]:
            work += _cost(v)
            if work > MAX_WORK:
                break
            _process_entry(path, client, scope, n, v, ctx, res)
            done += 1
        if done < min(total, MAX_SERVERS):
            status = "too_large"
            res.findings.append(Finding("S001", "high", RULES["S001"][1], "The analysis budget of this file was used up.",
                                        f"budget: {done} of {total} servers evaluated (more than {MAX_WORK} arguments, "
                                        "variables and headers)", path, client, ""))
        if total > MAX_SERVERS:
            res.findings.append(Finding("S001", "high", RULES["S001"][1], "The server list was cut off.",
                                        f"truncated: {MAX_SERVERS} of {total} servers evaluated", path, client, ""))
        res.configs.append({"path": path, "client": client, "status": status, "servers": res.count.get(path, 0)})
    res.findings.sort(key=Finding.key)
    if len(res.findings) > MAX_FINDINGS:
        total = len(res.findings)
        res.findings = res.findings[:MAX_FINDINGS]
        res.findings.append(Finding("S001", "high", RULES["S001"][1], "The finding list was cut off.",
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
        per: dict[str, list[Finding]] = {}
        for f in fs:
            if f.server:
                per.setdefault(f.server, []).append(f)
        kinds_of: dict[str, set] = {}
        for s in servers_by_cfg.get(p, []):
            kinds_of.setdefault(s["name"], set()).add(s["kind"])
        for nm in sorted(set(kinds_of) | set(per)):
            kinds = sorted(kinds_of.get(nm, ()))
            lines.append(f"  {nm}" + (f"  ({'/'.join(kinds)})" if kinds else ""))
            mine = per.get(nm, [])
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
                      "server": f.server, "title": f.title, "detail": f.detail, "evidence": f.evidence}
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
            loc = {"physicalLocation": {"artifactLocation": {"uri": _uri(f.cfg, root)}, "region": {"startLine": 1}}}
            if f.server:
                loc["logicalLocations"] = [{"name": f.server, "kind": "module"}]
            r["locations"] = [loc]
        results.append(r)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "mcpwarden-gate", "version": __version__, "rules": [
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
    L = ["# Generated by `mcpwarden-gate init`. Review the placeholders, then run `add` for each server.",
         "# Docs: https://www.a043.xyz/mcpwarden",
         "", "[gateway]",
         "# owner: the person or team the agent works for (used in egress checks)",
         'owner = "you@yourcompany.example"',
         "# egress_allow: domains data may leave to (emails, URLs in tool arguments) — add your own",
         'egress_allow = ["yourcompany.example"]',
         'lockfile = "mcp.lock.json"',
         'audit_log = "audit.jsonl"', 'initial_labels = ["D"]', ""]
    def _is_own_program(e) -> bool:
        """True when the entry's start command is mcpwarden-gate/mcp itself."""
        if not e.policy_cmd:
            return False
        try:
            toks, _ = resolve(expand(e.policy_cmd))
        except Exception:
            return False
        return bool(toks) and is_gateway(prog_name(toks[0]), toks[1:])

    stdio = sorted((e for e in res.entries if e.kind == "stdio" and e.policy_cmd and not _is_own_program(e)),
                   key=lambda e: (e.cfg, e.name, e.scope, e.policy_cmd))
    remote = sorted((e for e in res.entries if e.kind == "remote"), key=lambda e: (e.cfg, e.name, e.scope, e.masked_url or ""))
    done: set[tuple[str, ...]] = set()
    names: set[str] = set()
    blocks = []
    for e in stdio:
        key = norm_key(resolve(expand(e.policy_cmd))[0])
        if key in done:
            continue
        done.add(key)
        base = _tname(protect_free(e.name))
        name, n = base, 1
        while name in names:
            n += 1
            name = f"{base}_{n}"
        names.add(name)
        b = []
        if e.env_names:
            b.append("# env: " + ", ".join(fsafe(k) for k in e.env_names) + " (set from the environment at run time, never check in)")
        if PLACEHOLDER in "\0".join(e.policy_cmd):
            b.append(f"# {PLACEHOLDER}: the original held a secret; deliberately invalid, set it at run time before starting")
        b += [f"[servers.{name}]",
              "command = [" + ", ".join(_tstr(c) for c in e.policy_cmd) + "]",
              'trust = "third_party"', ""]
        blocks += b
    for e in remote:
        L.append(f"# remote server (HTTP/SSE): {e.sname} ({esc(e.masked_url or '')}) — add with url = \"...\" and trust")
    if remote:
        L.append("")
    L += blocks
    L += ["# No tool known (`review`/`derive` provide them). To fill in: add tools as \"server.tool\" to allow.",
          "[profiles.default]", "allow = []", ""]
    text = "\n".join(L)
    tomllib.loads(text)                  # never write a file the loader cannot read
    return text, len(names)
