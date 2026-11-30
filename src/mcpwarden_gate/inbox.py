"""The local approvals inbox (docs/SPEC-inbox.md, stage 5b).

A gated call is written as a request file into a state directory, and the gateway waits for a decision that a
person makes with ``mcpwarden-gate approve`` (terminal) or ``mcpwarden-ui --inbox`` (browser). Both of them
write a signed decision file next to the request. This module is the one place that knows the file protocol:
the gateway side (``Inbox``) and the person's side (``list_requests``, ``write_decision``) share it.

Rules the code keeps:

* fail closed: anything unexpected is a denial, never a grant;
* bound: a decision is signed (HMAC-SHA256, key in ``approvals.key``, 0600) over exactly this call (request id,
  tool, session, argument hash, decision, creation time), and it is used once;
* small and plain: the state directory is 0700 and ours, only regular files are read (never a symbolic link, a FIFO,
  a device or a directory), at most 64 KB each, at most 100 open requests;
* nothing foreign is trusted: the gateway reads from a decision file only the fields named in the spec, and no
  argument text, and the argument values appear nowhere but in the short-lived, shortened and masked ``preview``.

The honest limit (docs/inbox-limits.md): whoever can read the key and write into the state directory can sign a
decision, and a process of the same user can. The inbox protects against the model on the MCP channel and against
other web pages, not against an agent with a shell or a file tool, or a server of the gateway, under the same user.
The state directory therefore lives outside the policy directory and the servers' working directory by default, and
the gateway refuses to start with it anywhere they can reach (``unsafe_location``).
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path

MAX_FILE = 64 * 1024            # one request or decision file
MAX_OPEN = 100                  # requests open at the same time (more: "inbox full")
MAX_SCAN = 400                  # directory entries looked at in one listing (a flooded directory is not walked on)
POLL_INTERVAL = 0.2             # seconds between two looks at the decision file
KEY_BYTES = 32
KEY_NAME = "approvals.key"
APPROVALS_DIR = "approvals"
PREVIEW_FIELDS = 20
PREVIEW_VALUE = 200
PREVIEW_NAME = 80
DEFAULT_STATE_DIR = ".mcpwarden-gate"       # the old default next to the policy: no longer used, kept for the .gitignore
CHANNEL = "mcpwarden-gate/inbox/decision/v2"    # part of the MAC: a signature made for another purpose is no decision
STALE_AFTER = 60.0                          # seconds past its expiry a request is swept by whoever looks next

_ID = re.compile(r"[0-9a-f]{32}\Z")
_REQ_NAME = re.compile(r"([0-9a-f]{32})\.req\.json\Z")
_HEX64 = re.compile(r"[0-9a-f]{16,64}\Z")
DECISIONS = ("grant", "deny")
VIA = ("cli", "ui")


class InboxError(ValueError):
    """The inbox cannot be used (state directory or key). The text never holds a key or a request."""


class FileProblem(ValueError):
    """A request or decision file that must not be read: ``code`` is ``missing``, ``type``, ``size`` or ``io``."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class DecisionError(ValueError):
    """A decision that cannot be recorded: ``code`` is ``expired``, ``not_found``, ``already_decided``,
    ``bad_request`` or ``unavailable``."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------------------------ the state directory
def _euid() -> int | None:
    return os.geteuid() if hasattr(os, "geteuid") else None


def _check_dir(path: Path, what: str) -> None:
    """``path`` must be a real directory (no symbolic link), ours, with exactly the rights 0700."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise InboxError(f"{what} cannot be read: {exc.strerror or type(exc).__name__}") from None
    if stat.S_ISLNK(st.st_mode):
        raise InboxError(f"{what} is a symbolic link: name the directory itself")
    if not stat.S_ISDIR(st.st_mode):
        raise InboxError(f"{what} is not a directory")
    if _euid() is not None:
        if st.st_uid != _euid():
            raise InboxError(f"{what} belongs to another user")
        if stat.S_IMODE(st.st_mode) != 0o700:
            raise InboxError(f"{what} has the rights {stat.S_IMODE(st.st_mode):04o}: it must be 0700 (chmod 700)")


def _make_dir(path: Path) -> None:
    """Make a directory 0700. One that appeared a moment ago (several first starts at the same time) is fine: what
    is there is checked afterwards (``_check_dir``), never trusted."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        return
    os.chmod(path, 0o700)


def prepare_state_dir(state_dir: Path, *, create: bool) -> Path:
    """Check the state directory and its ``approvals`` subdirectory; with ``create`` make what is missing (0700).
    A directory with other rights, a symbolic link or a foreign owner is an ``InboxError``, not a repair."""
    state_dir = Path(state_dir)
    if not os.path.lexists(state_dir):
        if not create:
            raise InboxError("the state directory does not exist: run `mcpwarden-gate approve --init` first")
        try:
            state_dir.parent.mkdir(parents=True, exist_ok=True)
            _make_dir(state_dir)
        except OSError as exc:
            raise InboxError(f"cannot create the state directory: {exc.strerror or type(exc).__name__}") from None
    _check_dir(state_dir, "the state directory")
    sub = state_dir / APPROVALS_DIR
    if not os.path.lexists(sub):
        if not create:
            raise InboxError("the state directory has no approvals directory: run `mcpwarden-gate approve --init`")
        try:
            _make_dir(sub)
        except OSError as exc:
            raise InboxError(f"cannot create the approvals directory: {exc.strerror or type(exc).__name__}") from None
    _check_dir(sub, "the approvals directory")
    return state_dir


def create_key(state_dir: Path) -> bool:
    """Create ``approvals.key`` (32 random bytes, 0600). False if there is one already. The key is never returned,
    printed or logged. It is written complete into a temporary file (``O_EXCL``, 0600) and then published with a
    hard link, which fails if the name is taken: the first start wins, and a start that loses never sees half a key."""
    path = Path(state_dir) / KEY_NAME
    if os.path.lexists(path):
        return False
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    tmp = Path(state_dir) / f".key-{secrets.token_hex(8)}"
    try:
        fd = os.open(tmp, flags, 0o600)
    except OSError as exc:
        raise InboxError(f"cannot create the key file: {exc.strerror or type(exc).__name__}") from None
    try:
        data = secrets.token_bytes(KEY_BYTES)
        done = 0
        while done < len(data):
            done += os.write(fd, data[done:])
        os.fsync(fd)
    except OSError as exc:
        _unlink(tmp)
        raise InboxError(f"cannot create the key file: {exc.strerror or type(exc).__name__}") from None
    finally:
        os.close(fd)
    try:
        os.link(tmp, path)
    except FileExistsError:
        return False
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.ENOTSUP, errno.EXDEV, errno.EMLINK):   # no hard links here: rename if free
            if os.path.lexists(path):
                return False
            os.rename(tmp, path)
            return True
        raise InboxError(f"cannot create the key file: {exc.strerror or type(exc).__name__}") from None
    finally:
        _unlink(tmp)
    return True


def check_key_file(state_dir: Path) -> None:
    """The key file as the directory shows it, without reading it: a regular file (no link), ours, no group or other
    bits, exactly 32 bytes. For every new request and every decision the gateway looks at (``InboxError``)."""
    path = Path(state_dir) / KEY_NAME
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise InboxError(f"the key file cannot be read: {exc.strerror or type(exc).__name__}") from None
    if not stat.S_ISREG(st.st_mode):
        raise InboxError("the key file is not a regular file")
    if _euid() is not None:
        if st.st_uid != _euid():
            raise InboxError("the key file belongs to another user")
        if stat.S_IMODE(st.st_mode) & 0o177:
            raise InboxError(f"the key file has the rights {stat.S_IMODE(st.st_mode):04o}: it must be 0600 (chmod 600)")
    if st.st_size != KEY_BYTES:
        raise InboxError("the key file does not hold a key of 32 bytes")


def read_key(state_dir: Path) -> bytes:
    """The key: a regular file of exactly 32 bytes, ours, with the rights 0600 (no group or other bits)."""
    path = Path(state_dir) / KEY_NAME
    for _ in range(5):                       # a key file that is empty may be one that is just being written
        try:
            if os.lstat(path).st_size != 0:
                break
        except OSError:
            break
        time.sleep(0.1)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise InboxError("there is no key file: run `mcpwarden-gate approve --init`") from None
    except OSError as exc:
        raise InboxError(f"the key file cannot be read: {exc.strerror or type(exc).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InboxError("the key file is not a regular file")
        if _euid() is not None:
            if st.st_uid != _euid():
                raise InboxError("the key file belongs to another user")
            if stat.S_IMODE(st.st_mode) & 0o177:
                raise InboxError(f"the key file has the rights {stat.S_IMODE(st.st_mode):04o}: it must be 0600 (chmod 600)")
        if st.st_size != KEY_BYTES:
            raise InboxError("the key file does not hold a key of 32 bytes")
        data = os.read(fd, KEY_BYTES + 1)
    except OSError as exc:
        raise InboxError(f"the key file cannot be read: {exc.strerror or type(exc).__name__}") from None
    finally:
        os.close(fd)
    if len(data) != KEY_BYTES:
        raise InboxError("the key file does not hold a key of 32 bytes")
    return data


def init_state(state_dir: Path) -> tuple[Path, bool]:
    """``approve --init``: the state directory, the approvals directory and the key. ``(path, key_created)``."""
    prepare_state_dir(state_dir, create=True)
    created = create_key(state_dir)
    read_key(state_dir)                      # the key that is there must be one we may use
    return Path(state_dir), created


def default_state_dir(policy_sha256: str) -> Path:
    """The state directory when the policy names none: ``$XDG_STATE_HOME/mcpwarden-gate/<policy sha256[:12]>``
    (``~/.local/state/...`` without ``XDG_STATE_HOME``, on macOS too). Outside the policy directory and the servers'
    working directory, so a server that starts there does not find the key by its relative path."""
    base = os.environ.get("XDG_STATE_HOME", "")
    if not (base and os.path.isabs(base)):
        home = os.path.expanduser("~")
        if home == "~" or not os.path.isabs(home):
            raise InboxError("cannot find the default state directory: set state_dir in the policy or HOME / XDG_STATE_HOME")
        base = os.path.join(home, ".local", "state")
    return Path(base) / "mcpwarden-gate" / (policy_sha256 or "default")[:12]


def _under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip(os.sep) + os.sep)


def unsafe_location(state_dir: Path, *, policy_dir: Path | None, root: Path | None, cwds=()) -> str:
    """Why ``state_dir`` (resolved, symbolic links followed) is where a server of the gateway can reach it ("" if it
    is not): under the policy directory, under the servers' root or working directory, or a directory that holds one
    of them. Whoever starts in such a place finds the key by a relative path."""
    here = os.path.realpath(state_dir)
    for label, base in (("the policy directory", policy_dir), ("the servers' root directory", root),
                        *[("the working directory of a server", c) for c in cwds]):
        if base is None:
            continue
        b = os.path.realpath(base)
        if _under(here, b):
            return f"the state directory is inside {label} ({b})"
        if _under(b, here):
            return f"the state directory holds {label} ({b})"
    return ""


def in_git_work_tree(path: Path) -> bool:
    """Is ``path`` inside a directory that has a ``.git`` (a repository the key could be committed to)?"""
    p = os.path.realpath(path)
    while True:
        if os.path.lexists(os.path.join(p, ".git")):
            return True
        parent = os.path.dirname(p)
        if parent == p:
            return False
        p = parent


# ------------------------------------------------------------------------------------ reading and writing files
def read_small(path: Path, limit: int = MAX_FILE) -> bytes:
    """The bytes of a regular file of at most ``limit`` bytes, opened without waiting (``O_NONBLOCK``: a FIFO would
    wait for a writer for ever) and without following a symbolic link. Else ``FileProblem``."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        raise FileProblem("missing") from None
    except OSError as exc:
        raise FileProblem("type" if exc.errno in (errno.ELOOP, errno.ENXIO, errno.EISDIR) else "io") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileProblem("type")
        if st.st_size > limit:
            raise FileProblem("size")
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, limit + 1 - size)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise FileProblem("size")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        raise FileProblem("io") from None
    finally:
        os.close(fd)


def _write_temp(directory: Path, data: bytes) -> Path:
    tmp = directory / f".tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        done = 0
        while done < len(data):
            done += os.write(fd, data[done:])
    except BaseException:
        os.close(fd)
        _unlink(tmp)
        raise
    os.close(fd)
    return tmp


def _unlink(path: Path) -> bool:
    try:
        os.unlink(path)
        return True
    except OSError:
        return False


def _dumps(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def write_replace(directory: Path, name: str, obj) -> None:
    """Write a file atomically: a temporary file in the same directory (0600), then ``os.replace``."""
    data = _dumps(obj)
    if len(data) > MAX_FILE:
        raise InboxError("the file would be larger than the limit")
    tmp = _write_temp(directory, data)
    try:
        os.replace(tmp, directory / name)
    except BaseException:
        _unlink(tmp)
        raise


def write_once(directory: Path, name: str, obj) -> None:
    """Write a file atomically and never over an existing one (``FileExistsError``): a temporary file, then a hard
    link to the final name, which fails if the name is taken. The first writer wins."""
    data = _dumps(obj)
    if len(data) > MAX_FILE:
        raise InboxError("the file would be larger than the limit")
    tmp = _write_temp(directory, data)
    try:
        os.link(tmp, directory / name)
    finally:
        _unlink(tmp)


# ------------------------------------------------------------------------------------ the signature
def canonical(obj: dict) -> str:
    """The canonical text of a dict: the one the audit log's hash chain uses (``sort_keys``, ``ensure_ascii=False``,
    default separators)."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def decision_mac(key: bytes, *, id: str, tool: str, session_id: str, args_sha256: str, decision: str,
                 created_ts, via: str, display_sha256: str) -> str:
    """``HMAC-SHA256(key, canonical({id, tool, session_id, args_sha256, decision, created_ts, via, display_sha256,
    channel}))`` as lower-case hex. ``display_sha256`` binds the decision to what the person was shown, ``via`` to the
    channel they used, ``channel`` to this purpose."""
    body = canonical({"id": id, "tool": tool, "session_id": session_id, "args_sha256": args_sha256,
                      "decision": decision, "created_ts": created_ts, "via": via, "display_sha256": display_sha256,
                      "channel": CHANNEL})
    return hmac.new(key, body.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()


def display_digest(req: dict) -> str:
    """The digest of what a person is shown of a request (normalised, as ``normalise_request`` returns it): the readable
    form, the preview, the destinations, the reason, the control, the labels, the argument names and the expiry. A
    decision is signed over the digest of what was on the screen, and the gateway holds the digest of what it wrote."""
    body = {"form": req["form"], "preview": req["preview"], "preview_more": req["preview_more"],
            "destinations": req["destinations"], "reason": req["reason"], "control": req["control"],
            "labels_before": req["labels_before"], "args_names": req["args_names"], "expires_ts": req["expires_ts"]}
    return hashlib.sha256(canonical(body).encode("utf-8", "surrogatepass")).hexdigest()


# ------------------------------------------------------------------------------------ the request
def _number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _str(v, limit: int) -> str | None:
    return v[:limit] if isinstance(v, str) else None


def _str_list(v, count: int, limit: int) -> list[str] | None:
    if not isinstance(v, list):
        return None
    out = []
    for x in v[:count]:
        s = _str(x, limit)
        if s is None:
            return None
        out.append(s)
    return out


def _facts(v) -> dict:
    """The part of ``facts`` a view shows, bounded; anything else is dropped."""
    out = {"tool": "", "consequence": "", "reason": "", "destinations": [], "foreign": [], "obfuscated": [], "arg_len": 0,
           "dest_total": 0}
    if not isinstance(v, dict):
        return out
    for k in ("tool", "consequence", "reason"):
        out[k] = _str(v.get(k), 600) or ""
    for k in ("foreign", "obfuscated"):
        out[k] = _str_list(v.get(k), 50, 200) or []
    for k in ("arg_len", "dest_total"):
        if isinstance(v.get(k), int) and not isinstance(v.get(k), bool):
            out[k] = v[k]
    dests = []
    for d in (v.get("destinations") if isinstance(v.get("destinations"), list) else [])[:50]:
        if not isinstance(d, dict):
            continue
        dests.append({"raw": _str(d.get("raw"), 240) or "", "effective": _str(d.get("effective"), 240) or "",
                      "host": _str(d.get("host"), 240) or "", "kind": _str(d.get("kind"), 20) or "",
                      "flags": _str_list(d.get("flags"), 10, 40) or []})
    out["destinations"] = dests
    return out


def normalise_request(obj, name_id: str) -> dict | None:
    """A request as a reader may use it (bounded, typed), or None if the file is not a request of this name. It carries
    ``display_sha256``, the digest of what it shows (never the file's own claim). Normalising it again changes nothing."""
    if not isinstance(obj, dict) or obj.get("v") != 1 or obj.get("id") != name_id:
        return None
    if not (_number(obj.get("created_ts")) and _number(obj.get("expires_ts"))):
        return None
    session_id, tool, control, reason = (_str(obj.get(k), n) for k, n in
                                         (("session_id", 64), ("tool", 300), ("control", 80), ("reason", 600)))
    sha = obj.get("args_sha256")
    if None in (session_id, tool, control, reason) or not (isinstance(sha, str) and _HEX64.match(sha)):
        return None
    labels = _str_list(obj.get("labels_before"), 10, 4)
    names = _str_list(obj.get("args_names"), 100, 130)
    dests = _str_list(obj.get("destinations"), 100, 240)
    form = obj.get("form")
    preview = obj.get("preview")
    if None in (labels, names, dests) or not isinstance(form, dict) or not isinstance(preview, dict):
        return None
    message = _str(form.get("message"), 6000)
    if message is None:
        return None
    shown = {}
    for k, val in list(preview.items())[:PREVIEW_FIELDS]:
        if isinstance(k, str) and isinstance(val, str):
            shown[k[:PREVIEW_NAME * 2]] = val[:PREVIEW_VALUE * 2]
    more = obj.get("preview_more")
    req = {"v": 1, "id": name_id, "created_ts": obj["created_ts"], "expires_ts": obj["expires_ts"],
           "session_id": session_id, "tool": tool, "control": control, "reason": reason, "labels_before": labels,
           "args_sha256": sha, "args_names": names, "destinations": dests,
           "form": {"message": message, "facts": _facts(form.get("facts"))}, "preview": shown,
           "preview_more": more if isinstance(more, int) and not isinstance(more, bool) else 0}
    req["display_sha256"] = display_digest(req)          # of what is shown here, whatever the file says about it
    return req


def _refuse_constant(_name):
    raise ValueError("NaN and Infinity are no JSON")


def _refuse_float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("a number that is no number")
    return value


def _refuse_repeats(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("a repeated key")
        out[key] = value
    return out


def load_json(raw: bytes):
    """The JSON in ``raw``, strictly: no ``NaN``/``Infinity``, no repeated key in an object (which of the two would a
    reader take?), valid UTF-8. None if it is not."""
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_refuse_constant, parse_float=_refuse_float,
                          object_pairs_hook=_refuse_repeats)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


_load_json = load_json


def list_requests(state_dir: Path, now: float | None = None, limit: int = MAX_OPEN) -> tuple[list[dict], int]:
    """The open requests of a state directory, sorted by expiry (soonest first): ``(requests, invalid)``. A request
    is open if it is valid, not expired and has no decision yet. A file that cannot be used is counted in ``invalid``
    and never shown. At most ``MAX_SCAN`` directory entries are looked at."""
    now = time.time() if now is None else now
    directory = Path(state_dir) / APPROVALS_DIR
    out: list[dict] = []
    invalid = 0
    try:
        with os.scandir(directory) as it:
            names = []
            for entry in it:
                if len(names) >= MAX_SCAN:
                    invalid += 1
                    break
                m = _REQ_NAME.match(entry.name)
                if m:
                    names.append(m.group(1))
    except OSError:
        return [], 0
    for rid in sorted(names):
        try:
            obj = _load_json(read_small(directory / f"{rid}.req.json"))
        except FileProblem as exc:
            if exc.code != "missing":
                invalid += 1
            continue
        req = normalise_request(obj, rid)
        if req is None:
            invalid += 1
            continue
        if req["expires_ts"] <= now or os.path.lexists(directory / f"{rid}.dec.json"):
            continue
        out.append(req)
    out.sort(key=lambda r: (r["expires_ts"], r["id"]))
    return out[:limit], invalid


def write_decision(state_dir: Path, request, decision: str, via: str, now: float | None = None) -> dict:
    """Sign and write a person's decision on one open request. Raises ``DecisionError`` (``bad_request``,
    ``not_found``, ``expired``, ``already_decided``, ``unavailable``); the first decision for a request wins.

    ``request`` is the request the person was shown (a dict from ``list_requests``): the decision is signed over the
    digest of exactly that object, in memory, and nothing of the request is read from the disk again. A request id
    (a string) is accepted for callers that showed nothing (tests): the file is read once, then it is the same."""
    if isinstance(request, str):
        if not _ID.match(request):
            raise DecisionError("bad_request")
        try:
            obj = load_json(read_small(Path(state_dir) / APPROVALS_DIR / f"{request}.req.json"))
        except FileProblem as exc:
            raise DecisionError("not_found" if exc.code == "missing" else "bad_request") from None
        shown = normalise_request(obj, request)
    elif isinstance(request, dict) and isinstance(request.get("id"), str):
        shown = normalise_request(request, request["id"])
    else:
        shown = None
    if shown is None or decision not in DECISIONS or via not in VIA or not _ID.match(shown["id"]):
        raise DecisionError("bad_request")
    request_id = shown["id"]
    now = time.time() if now is None else now
    try:
        prepare_state_dir(state_dir, create=False)
        key = read_key(state_dir)
    except InboxError:
        raise DecisionError("unavailable") from None
    directory = Path(state_dir) / APPROVALS_DIR
    if shown["expires_ts"] <= now:
        raise DecisionError("expired")
    if os.path.lexists(directory / f"{request_id}.dec.json"):
        raise DecisionError("already_decided")
    if not os.path.lexists(directory / f"{request_id}.req.json"):
        raise DecisionError("not_found")                 # withdrawn by the gateway (or decided and cleaned up)
    doc = {"v": 1, "id": request_id, "decision": decision, "args_sha256": shown["args_sha256"],
           "decided_ts": round(now, 3), "via": via, "display_sha256": shown["display_sha256"],
           "mac": decision_mac(key, id=request_id, tool=shown["tool"], session_id=shown["session_id"],
                               args_sha256=shown["args_sha256"], decision=decision, created_ts=shown["created_ts"],
                               via=via, display_sha256=shown["display_sha256"])}
    try:
        write_once(directory, f"{request_id}.dec.json", doc)
    except FileExistsError:
        raise DecisionError("already_decided") from None
    except OSError:
        raise DecisionError("unavailable") from None
    return doc


def peek_request(state_dir: Path, request_id: str) -> dict | None:
    """The request of this id as a reader would see it, or None. Only for saying why a decision is refused."""
    if not (isinstance(request_id, str) and _ID.match(request_id)):
        return None
    try:
        return normalise_request(load_json(read_small(Path(state_dir) / APPROVALS_DIR / f"{request_id}.req.json")), request_id)
    except FileProblem:
        return None


def has_decision(state_dir: Path, request_id: str) -> bool:
    return bool(_ID.match(request_id)) and os.path.lexists(Path(state_dir) / APPROVALS_DIR / f"{request_id}.dec.json")


def sweep_stale(state_dir: Path, now: float | None = None) -> int:
    """Remove what a gateway that was killed left behind: requests that are more than ``STALE_AFTER`` seconds past
    their expiry (with their decisions), orphaned decisions and temporary files that are old. Only our own regular
    files in our own ``approvals`` directory, only the three kinds of name. The number of files removed."""
    return _sweep(Path(state_dir) / APPROVALS_DIR, time.time() if now is None else now)


def _sweep(directory: Path, now: float) -> int:
    try:
        with os.scandir(directory) as it:
            entries = [e.name for e in it][:MAX_SCAN * 4]
    except OSError:
        return 0
    removed = 0
    mine = _euid()

    def ours(path: Path):
        try:
            st = os.lstat(path)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode) or (mine is not None and st.st_uid != mine):
            return None
        return st

    for name in entries:
        path = directory / name
        m = _REQ_NAME.match(name)
        if not (m or name.endswith(".dec.json") or name.startswith(".tmp-")):
            continue
        st = ours(path)
        if st is None:
            continue
        age = now - st.st_mtime
        if m:
            try:
                obj = load_json(read_small(path))
            except FileProblem:
                obj = None
            exp = obj.get("expires_ts") if isinstance(obj, dict) else None
            if (_number(exp) and exp + STALE_AFTER < now) or (not _number(exp) and age > 3600):
                removed += _unlink(path)
                removed += _unlink(directory / f"{m.group(1)}.dec.json")
        elif age > 3600:
            removed += _unlink(path)
    return removed


# ------------------------------------------------------------------------------------ the gateway side
@dataclass
class Request:
    id: str
    created_ts: float
    expires_ts: float
    session_id: str
    tool: str
    args_sha256: str
    display_sha256: str             # of what the person is shown, as the gateway wrote it (held here, not read back)
    deadline: float                 # monotonic: the gateway's own clock for the wait


@dataclass
class Outcome:
    decision: str                   # grant | deny
    reason: str                     # "" for a grant; for a denial: declined, timeout, bad signature, mismatch, ...
    via: str                        # cli | ui for a decision a person made; gateway for everything else


class Inbox:
    """The gateway's end of the protocol: write a request, look for the decision, clean up."""

    def __init__(self, state_dir: Path, key: bytes, timeout: float):
        self.state_dir = Path(state_dir)
        self.directory = self.state_dir / APPROVALS_DIR
        self._key = key
        self.timeout = timeout
        self._open: dict[str, Request] = {}
        self._done: list[str] = []

    @classmethod
    def open(cls, state_dir: Path, timeout: float, *, create: bool = True) -> "Inbox":
        """Check the state directory, create the key at the first start, load it. ``InboxError`` if anything is wrong:
        the gateway does not start in the mode ``inbox`` then."""
        prepare_state_dir(state_dir, create=create)
        if create:
            create_key(state_dir)
        inbox = cls(state_dir, read_key(state_dir), timeout)
        inbox.sweep()
        return inbox

    # -- housekeeping
    def sweep(self, now: float | None = None) -> None:
        """Remove what a gateway that died left behind (``sweep_stale``). Never a request that is still open."""
        _sweep(self.directory, time.time() if now is None else now)

    def recheck(self) -> None:
        """The state directory, the approvals directory and the key file as they are now (``InboxError``): checked at
        every new request and every decision, not only at the start."""
        prepare_state_dir(self.state_dir, create=False)
        check_key_file(self.state_dir)

    def pending_count(self) -> int:
        try:
            with os.scandir(self.directory) as it:
                return sum(1 for e in it if _REQ_NAME.match(e.name))
        except OSError:
            return MAX_OPEN

    # -- one call
    def submit(self, *, session_id: str, tool: str, control: str, reason: str, labels_before: list[str],
               args_sha256: str, args_names: list[str], destinations: list[str], form: dict, preview: dict,
               preview_more: int = 0) -> Request:
        """Write the request. ``InboxError`` with the text ``inbox full`` or ``inbox unavailable``."""
        try:
            self.recheck()
        except InboxError:
            raise InboxError("inbox unavailable") from None
        if self.pending_count() >= MAX_OPEN:
            raise InboxError("inbox full")
        now = time.time()
        for _ in range(3):
            rid = secrets.token_hex(16)
            if os.path.lexists(self.directory / f"{rid}.dec.json"):
                # a decision that was there before the request: never honoured (and removed)
                _unlink(self.directory / f"{rid}.dec.json")
                raise InboxError("mismatch")
            if not os.path.lexists(self.directory / f"{rid}.req.json"):
                break
        else:
            raise InboxError("inbox unavailable")
        created, expires = round(now, 3), round(now + self.timeout, 3)
        doc = {"v": 1, "id": rid, "created_ts": created, "expires_ts": expires, "session_id": session_id, "tool": tool,
               "control": control, "reason": reason, "labels_before": list(labels_before), "args_sha256": args_sha256,
               "args_names": list(args_names), "destinations": list(destinations), "form": form, "preview": preview}
        if preview_more:
            doc["preview_more"] = preview_more
        try:
            seen = normalise_request(json.loads(_dumps(doc)), rid)      # what a reader will get out of the file
            if seen is None:
                raise InboxError("inbox unavailable")
            doc["display_sha256"] = seen["display_sha256"]
            write_replace(self.directory, f"{rid}.req.json", doc)
        except (OSError, InboxError, ValueError):
            raise InboxError("inbox unavailable") from None
        req = Request(rid, created, expires, session_id, tool, args_sha256, doc["display_sha256"],
                      time.monotonic() + self.timeout)
        self._open[rid] = req
        return req

    def poll(self, req: Request) -> Outcome | None:
        """The outcome of the wait, or None if there is none yet. Anything but a valid, timely, signed decision for
        exactly this request is a denial."""
        path = self.directory / f"{req.id}.dec.json"
        outcome = None
        if os.path.lexists(path):
            try:
                self.recheck()
            except InboxError:
                return Outcome("deny", "inbox unavailable", "gateway")
            outcome = self._read_decision(req, path)
        if outcome is not None and outcome.decision == "grant" and self._late(req):
            return Outcome("deny", "timeout", "gateway")
        if outcome is not None:
            return outcome
        if self._late(req):
            return Outcome("deny", "timeout", "gateway")
        return None

    @staticmethod
    def _late(req: Request) -> bool:
        return time.time() >= req.expires_ts or time.monotonic() >= req.deadline

    def _read_decision(self, req: Request, path: Path) -> Outcome:
        bad = lambda why: Outcome("deny", why, "gateway")   # noqa: E731
        try:
            doc = _load_json(read_small(path))
        except FileProblem:
            return bad("malformed")
        if not isinstance(doc, dict):
            return bad("malformed")
        decision, did, sha, mac = doc.get("decision"), doc.get("id"), doc.get("args_sha256"), doc.get("mac")
        shown, via = doc.get("display_sha256"), doc.get("via")
        if (doc.get("v") != 1 or decision not in DECISIONS or not isinstance(did, str) or not isinstance(sha, str)
                or not isinstance(mac, str) or len(mac) > 128 or not isinstance(shown, str) or len(shown) > 128
                or not isinstance(via, str) or via not in VIA):
            return bad("malformed")
        if did != req.id or sha != req.args_sha256 or shown != req.display_sha256:
            return bad("mismatch")                       # another call, or another display than the one written
        expected = decision_mac(self._key, id=req.id, tool=req.tool, session_id=req.session_id,
                                args_sha256=req.args_sha256, decision=decision, created_ts=req.created_ts,
                                via=via, display_sha256=req.display_sha256)
        try:
            ok = hmac.compare_digest(mac.encode("ascii"), expected.encode("ascii"))
        except UnicodeEncodeError:
            ok = False
        if not ok:
            return bad("bad signature")
        return Outcome("grant", "", via) if decision == "grant" else Outcome("deny", "declined", via)

    def finish(self, req: Request) -> list[str]:
        """Delete the request and its decision (a decision is never used twice). Returns the notes about files that
        should not be there: a second decision that turned up for a request that was already answered."""
        notes = []
        self._open.pop(req.id, None)
        _unlink(self.directory / f"{req.id}.req.json")
        _unlink(self.directory / f"{req.id}.dec.json")
        self._done = (self._done + [req.id])[-20:]
        for rid in self._done:
            late = self.directory / f"{rid}.dec.json"
            if os.path.lexists(late):
                _unlink(late)
                notes.append(f"ignored a second decision for request {rid[:8]}")
        return notes

    def close(self) -> None:
        """The gateway ends: its open requests go with it."""
        for req in list(self._open.values()):
            self.finish(req)
