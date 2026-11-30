"""The build of the interface and how the server serves it (docs/SPEC-ui2.md D3, D5 and P4).

* the allowlist of static files is generated from ``static/manifest.json``: only those paths, the content type fixed by
  the extension, every file checked against its size and sha256 when the server starts;
* a missing or wrong manifest, or a file that does not match it, stops the server (exit 2, a plain message);
* the model names its source (``source``: file names, never paths);
* the installed package holds every file of the build (``assets/`` and ``brand/`` too).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from uihelpers import ENTRY_CSS, ENTRY_JS, FAVICON, REPO, SID1, STATIC_DIR, allowed, rows, server_env, start_server, static_manifest, static_paths, write_log

FIXED_TYPES = {
    ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
    ".svg": "image/svg+xml", ".ico": "image/x-icon", ".png": "image/png", ".webp": "image/webp", ".woff2": "font/woff2",
    ".json": "application/json",
}


def server_module():
    from mcpwarden_ui import server
    return server


# =========================================================================== manifest <-> allowlist
def test_the_checked_in_build_matches_its_manifest():
    """Every file of static/ is listed, with the size and sha256 the manifest says; nothing else lies there."""
    m = static_manifest()
    assert m["manifest_version"] == 1 and m["entry"] == "index.html"
    listed = {f["path"] for f in m["files"]}
    on_disk = {p.relative_to(STATIC_DIR).as_posix() for p in STATIC_DIR.rglob("*") if p.is_file()}
    assert on_disk == listed | {"manifest.json"}, (on_disk ^ (listed | {"manifest.json"}))
    for f in m["files"]:
        data = (STATIC_DIR / f["path"]).read_bytes()
        assert len(data) == f["size"] and hashlib.sha256(data).hexdigest() == f["sha256"], f["path"]
    assert [f["path"] for f in m["files"]] == sorted(f["path"] for f in m["files"]), "the manifest is sorted (reproducible)"


def test_every_manifest_path_is_served_with_its_content_and_a_fixed_content_type(shared_server):
    m = static_manifest()
    for f in m["files"]:
        r = shared_server.get("/" + f["path"], auth=False)
        assert r.status == 200, f["path"]
        assert hashlib.sha256(r.body).hexdigest() == f["sha256"], f["path"]
        ext = os.path.splitext(f["path"])[1]
        assert r.header("content-type") == FIXED_TYPES[ext] == f["content_type"], (f["path"], r.header("content-type"))


def test_the_entry_page_is_served_at_slash_and_index_html_and_the_manifest_as_json(shared_server):
    page = shared_server.get("/index.html", auth=False)
    assert shared_server.get("/", auth=False).body == page.body
    assert page.header("content-type") == FIXED_TYPES[".html"]
    assert hashlib.sha256(page.body).hexdigest() == next(f["sha256"] for f in static_manifest()["files"] if f["path"] == "index.html")
    man = shared_server.get("/manifest.json", auth=False)
    assert man.status == 200 and man.header("content-type") == "application/json" and man.json() == static_manifest()


def test_all_the_types_of_the_build_are_covered_by_a_fixed_content_type():
    exts = {os.path.splitext(f["path"])[1] for f in static_manifest()["files"]}
    assert exts <= set(FIXED_TYPES), exts - set(FIXED_TYPES)
    assert {".js", ".css", ".html", ".svg", ".ico", ".png", ".webp", ".woff2"} <= exts, "the build has lost a kind of file"


@pytest.mark.parametrize("ext,sample", [(".js", ENTRY_JS), (".css", ENTRY_CSS), (".svg", FAVICON), (".html", "/index.html"),
                                        (".json", "/manifest.json")])
def test_the_content_type_does_not_depend_on_the_request(shared_server, ext, sample):
    for accept in ("text/html", "application/json", "*/*", "image/png"):
        r = shared_server.get(sample, auth=False, headers={"Accept": accept})
        assert r.header("content-type") == FIXED_TYPES[ext]


def test_fonts_images_and_icons_are_served_with_the_right_type(shared_server):
    for p in static_paths():
        ext = os.path.splitext(p)[1]
        if ext in (".woff2", ".png", ".webp", ".ico"):
            r = shared_server.get(p, auth=False)
            assert r.header("content-type") == FIXED_TYPES[ext], p
            assert r.header("x-content-type-options") == "nosniff" and r.header("cache-control") == "no-store"
            assert r.header("content-security-policy") is None, "only html and svg carry the CSP"
    assert any(p.endswith(".woff2") for p in static_paths())


def test_the_csp_has_font_src_and_nothing_unsafe_on_html_and_svg(shared_server):
    csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " \
          "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    for p in ("/", "/index.html", FAVICON):
        got = shared_server.get(p, auth=False).header("content-security-policy")
        assert got == csp, (p, got)
        assert "unsafe" not in got


def test_unlisted_and_foreign_paths_are_404_even_when_the_file_exists_in_the_directory(shared_server):
    # these exist in the source tree or beside the build, but not in the manifest
    for p in ("/vite-manifest.json", "/brand/README.md", "/../server.py", "/__init__.py", "/assets/", "/assets", "/brand",
              "/theme-init.js.map", "/manifest.json/", "/Manifest.json"):
        assert shared_server.get(p, auth=False).status == 404, p


def test_unlisted_files_in_the_directory_are_never_loaded(tmp_path):
    root = tmp_path / "static"
    shutil.copytree(STATIC_DIR, root)
    (root / "secret.txt").write_text("not listed")
    (root / "assets" / "extra.js").write_text("alert(1)")
    served = server_module().load_static(root)
    assert "/secret.txt" not in served and "/assets/extra.js" not in served
    assert set(served) == set(static_paths()) | {"/", "/index.html", "/manifest.json"}


# =========================================================================== load_static: what is refused
@pytest.fixture
def build(tmp_path):
    root = tmp_path / "static"
    shutil.copytree(STATIC_DIR, root)
    return root


def edit_manifest(root, fn):
    path = root / "manifest.json"
    m = json.loads(path.read_text())
    fn(m)
    path.write_text(json.dumps(m))


def refused(root):
    with pytest.raises(server_module().StaticError) as e:
        server_module().load_static(root)
    return str(e.value)


def test_the_unchanged_copy_loads(build):
    assert len(server_module().load_static(build)) == len(static_paths()) + 2   # plus '/' and '/manifest.json'


def test_a_missing_manifest_is_refused(build):
    (build / "manifest.json").unlink()
    assert "manifest.json" in refused(build)


def test_a_manifest_that_is_not_json_or_has_another_form_is_refused(build):
    (build / "manifest.json").write_text("{not json")
    assert "JSON" in refused(build)
    (build / "manifest.json").write_text("[]")
    assert "form" in refused(build)
    (build / "manifest.json").write_bytes(b"\xff\xfe")
    assert refused(build)


def test_a_wrong_version_an_empty_list_or_a_wrong_entry_is_refused(build):
    edit_manifest(build, lambda m: m.update(manifest_version=2))
    assert refused(build)
    shutil.copy(STATIC_DIR / "manifest.json", build / "manifest.json")
    edit_manifest(build, lambda m: m.update(files=[]))
    assert refused(build)
    shutil.copy(STATIC_DIR / "manifest.json", build / "manifest.json")
    edit_manifest(build, lambda m: m.update(entry="theme-init.js"))
    assert refused(build)


def test_a_changed_byte_is_refused(build):
    f = build / ENTRY_JS.lstrip("/")
    f.write_bytes(f.read_bytes()[:-1] + b"!")
    msg = refused(build)
    assert ENTRY_JS.lstrip("/") in msg and "sha256" in msg


def test_a_changed_size_is_refused(build):
    f = build / "index.html"
    f.write_bytes(f.read_bytes() + b" ")
    assert "index.html" in refused(build)


def test_a_missing_file_is_refused(build):
    (build / ENTRY_CSS.lstrip("/")).unlink()
    assert "missing" in refused(build)


def test_a_link_instead_of_a_file_is_refused(build):
    f = build / "theme-init.js"
    data = f.read_bytes()
    other = build / "other.js"
    other.write_bytes(data)
    f.unlink()
    f.symlink_to(other)
    assert "link" in refused(build)


@pytest.mark.parametrize("bad", ["../server.py", "/etc/passwd", "a//b.js", "a/../b.js", ".hidden.js", "a b.js", "x\\y.js",
                                 "assets/%2e%2e/x.js", "", "x.js\x00", 5, None, "manifest.json"])
def test_a_path_that_is_not_a_plain_relative_one_is_refused(build, bad):
    edit_manifest(build, lambda m: m["files"][0].update(path=bad))
    assert refused(build)


@pytest.mark.parametrize("ext", [".map", ".txt", ".py", ".exe", ".JS", ".json", ".html.bak", ""])
def test_a_type_without_a_fixed_content_type_is_refused(build, ext):
    first = static_manifest()["files"][0]
    new = "x" + ext
    (build / new).write_bytes((build / first["path"]).read_bytes())
    edit_manifest(build, lambda m: m["files"][0].update(path=new))
    assert refused(build)


def test_a_content_type_that_does_not_match_its_extension_is_refused(build):
    edit_manifest(build, lambda m: m["files"][0].update(content_type="text/html; charset=utf-8" if m["files"][0]["path"].endswith(".js") else "text/javascript"))
    assert "content type" in refused(build)


def test_a_duplicate_entry_and_bad_size_or_digest_values_are_refused(build):
    edit_manifest(build, lambda m: m["files"].append(dict(m["files"][0])))
    assert "twice" in refused(build)
    shutil.copy(STATIC_DIR / "manifest.json", build / "manifest.json")
    for field, value in (("size", "5"), ("size", -1), ("size", True), ("sha256", "XYZ"), ("sha256", 5), ("sha256", "A" * 64)):
        shutil.copy(STATIC_DIR / "manifest.json", build / "manifest.json")
        edit_manifest(build, lambda m: m["files"][0].update({field: value}))
        assert refused(build), (field, value)


# =========================================================================== the server does not start
def start_with_build(tmp_path, mutate):
    """Run the server with a copy of the package whose static directory was changed by ``mutate``."""
    pkg = tmp_path / "pkgsrc"
    shutil.copytree(REPO / "ui" / "src" / "mcpwarden_ui", pkg / "mcpwarden_ui", ignore=shutil.ignore_patterns("__pycache__"))
    mutate(pkg / "mcpwarden_ui" / "static")
    log = write_log(tmp_path / "l.jsonl", rows(SID1, [allowed(0)]))
    env = server_env()
    env["PYTHONPATH"] = f"{REPO / 'src'}:{pkg}"
    return subprocess.run([sys.executable, "-m", "mcpwarden_ui", "--log", str(log), "--port", "0", "--no-open"],
                          capture_output=True, text=True, env=env, timeout=30, stdin=subprocess.DEVNULL)


def test_the_server_starts_with_the_copy_of_the_package(tmp_path):
    """The positive control of the next tests: a copy of the package with an untouched build starts."""
    pkg = tmp_path / "pkgsrc"
    shutil.copytree(REPO / "ui" / "src" / "mcpwarden_ui", pkg / "mcpwarden_ui", ignore=shutil.ignore_patterns("__pycache__"))
    log = write_log(tmp_path / "l.jsonl", rows(SID1, [allowed(0)]))
    srv = start_server(log, env={"PYTHONPATH": f"{REPO / 'src'}:{pkg}"})
    try:
        assert srv.get("/", auth=False).status == 200
    finally:
        srv.stop()


def test_the_server_does_not_start_without_the_manifest(tmp_path):
    r = start_with_build(tmp_path, lambda d: (d / "manifest.json").unlink())
    assert r.returncode == 2
    assert "manifest.json" in r.stderr and "Traceback" not in r.stderr
    assert "listening" not in r.stdout, "nothing may be announced"


def test_the_server_does_not_start_when_a_file_does_not_match_the_manifest(tmp_path):
    def mutate(d):
        f = d / ENTRY_JS.lstrip("/")
        f.write_bytes(f.read_bytes() + b"\n// tampered")
    r = start_with_build(tmp_path, mutate)
    assert r.returncode == 2
    assert "does not match" in r.stderr and "Traceback" not in r.stderr and "listening" not in r.stdout


def test_the_server_does_not_start_when_a_listed_file_is_gone(tmp_path):
    r = start_with_build(tmp_path, lambda d: (d / "theme-init.js").unlink())
    assert r.returncode == 2 and "theme-init.js" in r.stderr and "Traceback" not in r.stderr


def test_the_server_does_not_start_with_a_manifest_that_lists_a_path_outside(tmp_path):
    def mutate(d):
        edit_manifest(d, lambda m: m["files"][0].update(path="../__init__.py"))
    r = start_with_build(tmp_path, mutate)
    assert r.returncode == 2 and "Traceback" not in r.stderr and "listening" not in r.stdout


# =========================================================================== the source of the model
def model_of(log, **kw):
    srv = start_server(log, **kw)
    try:
        return srv.model()
    finally:
        srv.stop()


def test_the_model_names_its_log_and_its_policy(tmp_path):
    log = write_log(tmp_path / "audit-2026.jsonl", rows(SID1, [allowed(0)]))
    pol = tmp_path / "gateway.toml"
    pol.write_text('[gateway]\nowner = "o@example.com"\negress_allow = ["yourcompany.example"]\n')
    m = model_of(log, policy=pol)
    assert m["source"] == {"log_name": "audit-2026.jsonl", "policy_name": "gateway.toml"}


def test_the_policy_name_is_null_without_a_policy(tmp_path):
    log = write_log(tmp_path / "audit.jsonl", rows(SID1, [allowed(0)]))
    assert model_of(log)["source"] == {"log_name": "audit.jsonl", "policy_name": None}


def test_the_source_of_a_directory_log_is_the_name_of_the_directory(tmp_path):
    d = tmp_path / "audit-dir"
    d.mkdir()
    write_log(d / f"{SID1}.jsonl", rows(SID1, [allowed(0)]))
    assert model_of(d)["source"]["log_name"] == "audit-dir"


def test_the_source_is_names_only_never_a_path(tmp_path):
    sub = tmp_path / "some" / "where" / "private"
    sub.mkdir(parents=True)
    log = write_log(sub / "a.jsonl", rows(SID1, [allowed(0)]))
    pol = sub / "p.toml"
    pol.write_text('[gateway]\nowner = "o@example.com"\n')
    m = model_of(log, policy=pol)
    text = json.dumps(m["source"])
    assert "/" not in text and "private" not in text and str(tmp_path) not in json.dumps(m)


def test_a_hostile_file_name_is_made_visible_and_cut(tmp_path):
    name = "a‮<b>x​" + "n" * 150 + ".jsonl"
    try:
        log = write_log(tmp_path / name, rows(SID1, [allowed(0)]))
    except OSError:
        pytest.skip("the file system does not take this name")
    src = model_of(log)["source"]
    assert "‮" not in src["log_name"] and "​" not in src["log_name"], "control and bidi characters become \\uXXXX"
    assert "\\u202e" in src["log_name"] and "<b>" in src["log_name"], "markup stays, as text"
    assert src["log_name"].endswith("…") and len(src["log_name"]) < len(name), "cut (the escapes of the first 80 characters stay whole)"


def test_the_source_does_not_change_the_rest_of_the_model(tmp_path):
    log = write_log(tmp_path / "a.jsonl", rows(SID1, [allowed(0)]))
    m = model_of(log)
    assert "events" not in m and m["model_version"] == 1 and set(m) >= {"summary", "sessions", "chain", "source"}


# =========================================================================== the installed package
def test_the_installed_package_holds_every_file_of_the_build(tmp_path):
    """``pip install --no-deps --target`` of ui/: assets/ and brand/ are in the package, byte for byte."""
    target = tmp_path / "site"
    work = tmp_path / "ui-copy"
    shutil.copytree(REPO / "ui", work, ignore=shutil.ignore_patterns("node_modules", "frontend", "build", "*.egg-info", "__pycache__", "tests"))
    r = subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps", "--no-build-isolation", "--disable-pip-version-check",
                        "--quiet", "--target", str(target), str(work)], capture_output=True, text=True, timeout=240)
    if r.returncode != 0:
        pytest.skip(f"pip could not build the package here (no setuptools?): {r.stderr[-300:]}")
    static = target / "mcpwarden_ui" / "static"
    manifest = json.loads((static / "manifest.json").read_text())
    assert manifest == static_manifest()
    installed = {p.relative_to(static).as_posix() for p in static.rglob("*") if p.is_file()}
    assert installed == {f["path"] for f in manifest["files"]} | {"manifest.json"}
    assert any(p.startswith("assets/") for p in installed) and any(p.startswith("brand/") for p in installed)
    for f in manifest["files"]:
        assert hashlib.sha256((static / f["path"]).read_bytes()).hexdigest() == f["sha256"], f["path"]
    # and the installed package starts and serves it
    log = write_log(tmp_path / "l.jsonl", rows(SID1, [allowed(0)]))
    srv = start_server(log, env={"PYTHONPATH": f"{REPO / 'src'}:{target}"})
    try:
        assert srv.get(ENTRY_JS, auth=False).status == 200 and srv.get("/brand/a43-logo-sm.webp", auth=False).status == 200
        assert re.search(r"/(?:site)/", srv.cmd[0]) is None
    finally:
        srv.stop()
