# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Fetch selected skill folders from an upstream repo into quarantine/ (S2.1).

    python3 scripts/quarantine_fetch.py sources.yaml <source-id> [--out quarantine]

Nothing from the upstream repo is executed or interpreted:
- No clone and no checkout. Git runs with a fresh, minimal environment (no system
  or global config, no parent GIT_* variables), hooks disabled, only https allowed,
  object fsck on, LFS smudge skipped, literal pathspecs.
- Provenance: the pinned commit must be reachable from an upstream branch or tag
  (checked on a commit-only, treeless fetch), so a SHA that exists only in a pull
  request ref is refused.
- Content: one commit fetched by SHA (depth 1). Sizes come from `ls-tree -l` and are
  checked before any blob is read; every git output is read with a byte cap, so a
  tree or blob bomb stops early. Files are read as raw blobs, so .gitattributes
  filters, export-subst, LFS and hooks never apply. Symlinks, submodules, LFS
  pointers, non-portable names, case collisions and overlapping paths are refused.
- License (heuristic pre-filter, human approval still required): a LICENSE must exist
  at the repo root or in every requested path. Every license-like file (LICENSE*,
  COPYING*, EULA*, PATENTS*, *-LICENSE, LICENSES/...) at the root, in the folders
  leading to each path and anywhere inside the fetched tree must match the declared
  license (scripts/lib/license_text.py); notice-like files must carry no restriction
  markers. Copyright lines go into the report for the reviewer.
- Output: <out>/<id>/<commit>/ (dirs 0700, files 0600/0700), written in a staging
  folder and renamed, never over an existing folder, with each path's
  sha256-tree-v1 hash in the printed JSON report.
On failure: a sanitized one-line error on stderr and exit 1.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, os.path.join(HERE, "ci"))
import content_hash as ch  # noqa: E402
import check_licenses as cl  # noqa: E402
import license_text as lt  # noqa: E402

with open(os.path.join(HERE, "..", "schemas", "sources.schema.json"), encoding="utf-8") as _f:
    _SRC = json.load(_f)["properties"]["sources"]["items"]["properties"]

# One source of truth: the patterns come from schemas/sources.schema.json.
ID_RE = re.compile(_SRC["id"]["pattern"])
REPO_RE = re.compile(_SRC["repo"]["pattern"])
SHA_RE = re.compile(_SRC["commit"]["pattern"])
PATH_RE = re.compile(_SRC["paths"]["items"]["pattern"])
LFS_POINTER = b"version https://git-lfs.github.com/spec/v1"
# License-like names must match the declared license; notice-like names must carry no
# restriction markers. Matching is on the name without its extension, case-insensitive.
LICENSE_FILE = re.compile(r"(?:un)?licen[cs](?:e|es|ing)?\d*(?:[._-].*)?|copying(?:[._-].*)?|eula(?:[._-].*)?|"
                          r"patents?(?:[._-].*)?|.*[._-](?:un)?licen[cs](?:e|es|ing)?\d*", re.I)
NOTICE_FILE = re.compile(r"(?:third[_-]?party[_-]?)?notices?(?:[._-].*)?|.*[._-]notices?", re.I)


def _kind_of(name: str) -> str | None:
    stem = name.split(".", 1)[0] if not name.startswith(".") else name
    if LICENSE_FILE.fullmatch(stem):
        return "license"
    if NOTICE_FILE.fullmatch(stem):
        return "notice"
    return None
FETCH_TIMEOUT = 300
LOCAL_TIMEOUT = 60
LS_TREE_CAP = 8 * 1024 * 1024    # bytes of ls-tree output before we stop reading
LIST_CAP = 64 * 1024 * 1024      # bytes of ref lists for the provenance check
ERR_CAP = 64 * 1024


class FetchError(Exception):
    pass


def _git_env(home: str) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": home,
        "XDG_CONFIG_HOME": os.path.join(home, "xdg"),
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/false",
        "SSH_ASKPASS": "/bin/false",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_TEMPLATE_DIR": os.path.join(home, "no-templates"),
    }
    # Proxy and CA settings are kept so the fetch works behind a corporate proxy.
    for k, v in os.environ.items():
        if k.lower() in ("https_proxy", "no_proxy", "ssl_cert_file", "git_ssl_cainfo"):
            env[k] = v
    return env


_GIT_FLAGS = (
    "-c", "core.hooksPath=" + os.devnull,
    "-c", "core.fsmonitor=false",
    "-c", "core.symlinks=false",
    "-c", "gc.auto=0",
    "-c", "maintenance.auto=false",
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "transfer.fsckObjects=true",
    "-c", "fetch.recurseSubmodules=false",
    "-c", "submodule.recurse=false",
    "-c", "credential.helper=",
    "-c", "pack.threads=1",
    "-c", "index.threads=1",
)


def _kill(p: subprocess.Popen) -> None:
    try:
        os.killpg(p.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _run(argv: list[str], env: dict, *, data: bytes | None = None, cap: int, timeout: int, what: str) -> bytes:
    """Runs a command, reading stdout with a hard byte cap. Kills the whole process group on
    timeout or when the cap is exceeded. stderr is discarded (it may hold upstream text)."""
    try:
        p = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as e:
        raise FetchError(f"{what} failed: {type(e).__name__}") from None
    if data is not None:
        def feed():
            try:
                p.stdin.write(data)
                p.stdin.close()
            except OSError:
                pass
        threading.Thread(target=feed, daemon=True).start()
    state = {"timed_out": False}

    def on_timeout():
        state["timed_out"] = True
        _kill(p)
    timer = threading.Timer(timeout, on_timeout)
    timer.start()
    chunks, size, over = [], 0, False
    try:
        while True:
            chunk = p.stdout.read(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > cap:
                over = True
                _kill(p)
                break
            chunks.append(chunk)
        p.wait()
    finally:
        timer.cancel()
        if p.poll() is None:  # interrupted (e.g. Ctrl-C): do not leave git running
            _kill(p)
            p.wait()
        p.stdout.close()
    if over:
        raise FetchError(f"{what} output too large")
    if state["timed_out"]:
        raise FetchError(f"{what} timed out")
    if p.returncode != 0:
        raise FetchError(f"{what} failed (exit {p.returncode})")
    return b"".join(chunks)


def _git(gitdir: str, env: dict, *args: str, data: bytes | None = None, cap: int = LS_TREE_CAP,
         timeout: int = LOCAL_TIMEOUT, pre: tuple[str, ...] = ()) -> bytes:
    return _run(["git", "--git-dir", gitdir, *_GIT_FLAGS, *pre, *args], env, data=data, cap=cap,
                timeout=timeout, what=f"git {args[0]}")


def _init(path: str, env: dict) -> None:
    _run(["git", "init", "-q", "--bare", path], env, cap=ERR_CAP, timeout=LOCAL_TIMEOUT, what="git init")


def load_source(sources_path: str, source_id: str) -> dict:
    import yaml  # pyyaml, pinned in CI
    from jsonschema import Draft202012Validator, FormatChecker
    with open(sources_path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    with open(os.path.join(HERE, "..", "schemas", "sources.schema.json"), encoding="utf-8") as f:
        schema = json.load(f)
    errors = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(doc))
    if errors:
        raise FetchError(f"sources file invalid ({len(errors)} schema error(s))")
    matches = [s for s in doc["sources"] if s["id"] == source_id]
    if len(matches) != 1:
        raise FetchError("source id not found (or not unique)")
    src = matches[0]
    if src["status"] in ("rejected", "yanked"):
        raise FetchError(f"source is {src['status']}")
    return src


def _validate_src(src: dict, allow_file_remote: bool) -> list[str]:
    """Re-checks the fields fetch() relies on, so the API is safe without the CLI's schema check."""
    if not (isinstance(src.get("id"), str) and ID_RE.match(src["id"])):
        raise FetchError("invalid source id")
    if not (isinstance(src.get("commit"), str) and SHA_RE.match(src["commit"])):
        raise FetchError("commit must be a full 40-hex SHA")
    repo = src.get("repo")
    if not isinstance(repo, str):
        raise FetchError("invalid repo")
    if not allow_file_remote:
        segs = repo.split("/")[3:]
        if not REPO_RE.match(repo) or any(s in (".", "..") or s.startswith(".") for s in segs):
            raise FetchError("repo must be https://github.com/<owner>/<repo>")
    paths = src.get("paths")
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) and PATH_RE.match(p) for p in paths):
        raise FetchError("invalid paths")
    low = [p.lower() for p in paths]
    for i, a in enumerate(low):
        for j, b in enumerate(low):
            if i != j and (a == b or b.startswith(a + "/")):
                raise FetchError("requested paths overlap or differ only in case")
    if src.get("license") not in cl.ALLOWED:
        raise FetchError("declared license not allowed")
    return paths


def _check_provenance(work: str, env: dict, repo: str, commit: str, pre: tuple[str, ...]) -> None:
    """The pinned commit must be an ancestor of (or equal to) an upstream branch or tag tip.
    Only refs/heads and refs/tags are fetched, so pull-request refs never count."""
    gd = os.path.join(work, "graph.git")
    _init(gd, env)
    # A treeless fetch needs the remote to be a promisor; afterwards that is switched off
    # again, so the checks below can never trigger a lazy fetch of missing objects.
    for key, value in (("core.repositoryformatversion", "1"), ("remote.up.url", repo),
                       ("remote.up.promisor", "true"), ("remote.up.partialclonefilter", "tree:0"),
                       ("extensions.partialClone", "up")):
        _git(gd, env, "config", key, value, cap=ERR_CAP)
    _git(gd, env, "fetch", "-q", "--filter=tree:0", "--no-tags", "--no-recurse-submodules",
         "--no-write-fetch-head", "up", "+refs/heads/*:refs/up/heads/*", "+refs/tags/*:refs/up/tags/*",
         cap=ERR_CAP, timeout=FETCH_TIMEOUT, pre=pre)
    for key in ("extensions.partialClone", "remote.up.promisor", "remote.up.url"):
        _git(gd, env, "config", "--unset", key, cap=ERR_CAP)
    try:
        _git(gd, env, "cat-file", "-e", f"{commit}^{{commit}}", cap=ERR_CAP)
    except FetchError:
        raise FetchError("pinned commit is not on any upstream branch or tag") from None
    _git(gd, env, "commit-graph", "write", "--reachable", cap=ERR_CAP, timeout=FETCH_TIMEOUT)
    out = _git(gd, env, "for-each-ref", "--count=1", "--format=%(refname)", f"--contains={commit}",
               "refs/up/", cap=LIST_CAP, timeout=FETCH_TIMEOUT)
    if not out.strip():
        raise FetchError("pinned commit is not on any upstream branch or tag")


def _ls(gitdir: str, env: dict, commit: str, path: str | None, *, recursive: bool):
    """(mode, type, sha, size, relpath) entries from `ls-tree -l -z`, with a byte cap."""
    args = ["ls-tree", "-l", "-z", "--full-tree"] + (["-r"] if recursive else []) + [commit]
    if path:
        args += ["--", path]
    out = _git(gitdir, env, *args)
    entries = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, sep, name = rec.partition(b"\t")
        parts = meta.split()
        if not sep or len(parts) != 4:
            raise FetchError("unexpected ls-tree output")
        mode, kind, sha, size = (x.decode("ascii") for x in parts)
        try:
            rel = name.decode("utf-8")
        except UnicodeDecodeError:
            raise FetchError("non-UTF-8 file name in upstream") from None
        entries.append((mode, kind, sha, -1 if size == "-" else int(size), rel))
        if len(entries) > ch.MAX_FILES:
            raise FetchError("too many files")
    return entries


def _plan_path(gitdir: str, env: dict, commit: str, path: str):
    files = []
    for mode, kind, sha, size, rel in _ls(gitdir, env, commit, path, recursive=True):
        if mode == "120000":
            raise FetchError("symlink in upstream path")
        if mode == "160000" or kind == "commit":
            raise FetchError("submodule in upstream path")
        if mode not in ("100644", "100755") or kind != "blob":
            raise FetchError("unsupported entry type in upstream path")
        if not rel.startswith(path + "/"):
            raise FetchError("entry outside requested path")
        if size > ch.MAX_FILE_BYTES:
            raise FetchError("file too large")
        files.append((mode, sha, size, rel))
    if not files:
        raise FetchError("path is empty or missing at this commit")
    return files


def _check_names(files) -> None:
    dirs, total = set(), 0
    for _, _, size, rel in files:
        total += size
        parts = rel.split("/")
        if len(parts) > ch.MAX_DEPTH or len(rel) > ch.MAX_PATH_LEN:
            raise FetchError("path too deep or too long")
        for p in parts:
            try:
                ch.check_name(p)
            except ch.ContentHashError:
                raise FetchError("non-portable file name in upstream path") from None
        for i in range(1, len(parts)):
            dirs.add("/".join(parts[:i]))
    if len(files) > ch.MAX_FILES:
        raise FetchError("too many files")
    if len(dirs) > ch.MAX_DIRS:
        raise FetchError("too many directories")
    if total > ch.MAX_TOTAL_BYTES:
        raise FetchError("tree too large")
    seen = {}
    for name in [f[3] for f in files] + sorted(dirs):
        key = name.lower()
        if key in seen and seen[key] != name:
            raise FetchError("case-insensitive name collision")
        seen[key] = name


def _read_blobs(gitdir: str, env: dict, wanted: dict[str, int]) -> dict[str, bytes]:
    """Reads blobs whose sizes are already known and checked, with a matching byte cap."""
    if not wanted:
        return {}
    shas = sorted(wanted)
    cap = sum(wanted.values()) + 128 * len(shas) + 1024
    out = _git(gitdir, env, "cat-file", "--batch", data=("\n".join(shas) + "\n").encode(), cap=cap)
    blobs, pos = {}, 0
    for sha in shas:
        nl = out.find(b"\n", pos)
        if nl < 0:
            raise FetchError("truncated output from git")
        header = out[pos:nl].decode("ascii", "replace").split(" ")
        if len(header) != 3 or header[0] != sha or header[1] != "blob" or header[2] != str(wanted[sha]):
            raise FetchError("unexpected object from git")
        size = wanted[sha]
        data = out[nl + 1:nl + 1 + size]
        if len(data) != size or out[nl + 1 + size:nl + 2 + size] != b"\n":
            raise FetchError("truncated object from git")
        blobs[sha] = data
        pos = nl + 2 + size
    return blobs


_CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x80-\x9f\u2028\u2029]|\r(?!\n)")
TEXT_EXT = {".md", ".markdown", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
            ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".tf", ".hcl", ".html", ".htm", ".xml",
            ".csv", ".tsv", ".sql", ".lua", ".pl", ".rb", ".go", ".rs", ".ps1", ".mk", ".tpl", ".j2", ".env",
            ".example", ".gitignore", ".dockerignore", ".skillignore"}


def _hidden_control(data: bytes, rel: str = "") -> bool:
    """True for text a person reading the file in a terminal or editor may not see (RT1-04, RT1
    review issue 5): C0/C1 controls other than tab and line ends, lone CR, U+2028/2029 and
    invisible format characters (bidi overrides, zero-width, tags, soft hyphen, BOM after the
    start). A zero-width joiner is allowed between two non-ASCII characters (emoji sequences).
    A file with a text extension, or without NUL bytes, must be valid UTF-8."""
    name = rel.rsplit("/", 1)[-1].lower()
    texty = os.path.splitext(name)[1] in TEXT_EXT or name in TEXT_EXT or name in {"makefile", "dockerfile"}
    if b"\x00" in data and not texty:
        return False  # binary; the scanners mark it incomplete
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    if _CONTROL.search(text):
        return True
    for i, ch in enumerate(text):
        if ord(ch) < 0xAD or unicodedata.category(ch) != "Cf":
            continue
        if ch == "\ufeff" and i == 0:
            continue
        if (ch == "\u200d" and 0 < i < len(text) - 1 and ord(text[i - 1]) > 0x7F
                and ord(text[i + 1]) > 0x7F):
            continue
        return True
    return False


def _show(rel: str) -> str:
    """Upstream file name made safe to print."""
    return re.sub(r"[^A-Za-z0-9._/-]", "?", rel)[:120]


def _license_files(gitdir: str, env: dict, commit: str, paths: list[str]):
    """License-like and notice-like files at the root, in the folders leading to each path and
    inside matching folders such as LICENSES/. Files inside the requested paths are added later."""
    folders = {""}
    for p in paths:
        parts = p.split("/")
        for i in range(1, len(parts)):
            folders.add("/".join(parts[:i]))
    found = {}
    for folder in sorted(folders):
        for mode, kind, sha, size, rel in _ls(gitdir, env, commit, folder + "/" if folder else None,
                                              recursive=False):
            what = _kind_of(rel.rsplit("/", 1)[-1])
            if what is None:
                continue
            if kind == "tree":
                for m2, k2, s2, z2, r2 in _ls(gitdir, env, commit, rel, recursive=True):
                    found[r2] = (what, m2, k2, s2, z2)
            else:
                found[rel] = (what, mode, kind, sha, size)
    return found


def _check_license(gitdir: str, env: dict, commit: str, paths: list[str], declared: str,
                   tree_files) -> list[dict]:
    found = _license_files(gitdir, env, commit, paths)
    for mode, sha, size, rel in tree_files:
        what = _kind_of(rel.rsplit("/", 1)[-1])
        if what:
            found[rel] = (what, mode, "blob", sha, size)
    for rel, (_, mode, kind, _, size) in found.items():
        if kind != "blob" or mode not in ("100644", "100755"):
            raise FetchError("license or notice file is not a plain file")
        if size > 256 * 1024:
            raise FetchError("license or notice file too large")
    lic = {r: v for r, v in found.items() if v[0] == "license"}
    at_root = any("/" not in r for r in lic)
    per_path = all(any(r.rsplit("/", 1)[0] == p for r in lic) for p in paths)
    if not (at_root or per_path):
        raise FetchError("no LICENSE file at the upstream repo root or in each requested path")
    blobs = _read_blobs(gitdir, env, {v[3]: v[4] for v in found.values()})
    review = []
    for rel, (what, _, _, sha, _) in sorted(found.items()):
        text = blobs[sha].decode("utf-8", errors="replace")
        if what == "license":
            if not lt.matches(text, declared):
                raise FetchError(f"{_show(rel)} does not match {declared} (manual review needed)")
            review.append({"file": rel, "copyright": lt.copyright_lines(text)})
        else:
            flat = lt.normalize(text)
            if any(rx.search(flat) for rx in cl.MARKERS) or re.search(r"\bcommercial\b", flat):
                raise FetchError(f"{_show(rel)}: notice file carries a restriction marker (manual review needed)")
            review.append({"file": rel, "notice": True})
    return review


def _mkdirs(base: str, rel_dir: str) -> str:
    cur = base
    for part in rel_dir.split("/") if rel_dir else []:
        cur = os.path.join(cur, part)
        try:
            os.mkdir(cur, 0o700)
        except FileExistsError:
            if os.path.islink(cur) or not os.path.isdir(cur):
                raise FetchError("unexpected file in staging folder") from None
    return cur


def _write_tree(dest: str, files, blobs: dict[str, bytes]) -> None:
    for mode, sha, _, rel in files:
        parent = _mkdirs(dest, rel.rsplit("/", 1)[0] if "/" in rel else "")
        full = os.path.join(parent, rel.rsplit("/", 1)[-1])
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(full, flags, 0o700 if mode == "100755" else 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(blobs[sha])


def fetch(src: dict, out_root: str, *, _allow_file_remote: bool = False) -> dict:
    """Fetches one source into out_root/<id>/<commit>. `_allow_file_remote` is for tests only."""
    paths = _validate_src(src, _allow_file_remote)
    repo, commit = src["repo"], src["commit"]
    dest = os.path.join(out_root, src["id"], commit)
    if os.path.lexists(dest):
        raise FetchError("destination already exists; remove it first")

    old_umask = os.umask(0o077)
    work = tempfile.mkdtemp(prefix="hdk-qf-")
    try:
        env = _git_env(work)
        pre: tuple[str, ...] = ()
        if _allow_file_remote:
            env["GIT_ALLOW_PROTOCOL"] = "https:file"
            pre = ("-c", "protocol.file.allow=always")

        _check_provenance(work, env, repo, commit, pre)

        gitdir = os.path.join(work, "repo.git")
        _init(gitdir, env)
        _git(gitdir, env, "fetch", "-q", "--depth=1", "--no-tags", "--no-recurse-submodules",
             "--no-write-fetch-head", repo, f"{commit}:refs/hdk/pinned", cap=ERR_CAP, timeout=FETCH_TIMEOUT,
             pre=pre)
        got = _git(gitdir, env, "rev-parse", "--verify", "refs/hdk/pinned^{commit}", cap=ERR_CAP).decode().strip()
        if got != commit:
            raise FetchError("fetched commit does not match the pinned SHA")

        plan = [(p, _plan_path(gitdir, env, commit, p)) for p in paths]
        all_files = [f for _, fs in plan for f in fs]
        _check_names(all_files)
        review = _check_license(gitdir, env, commit, paths, src["license"], all_files)
        blobs = _read_blobs(gitdir, env, {sha: size for _, sha, size, _ in all_files})
        if any(b.startswith(LFS_POINTER) for b in blobs.values()):
            raise FetchError("Git LFS pointer in upstream path (LFS content is not fetched)")
        for _, sha, _, rel in all_files:
            if _hidden_control(blobs[sha], rel):
                raise FetchError(f"{_show(rel)}: hidden control or format characters, or a text file "
                                 "that is not UTF-8 (RT1-04)")

        id_dir = os.path.join(out_root, src["id"])
        try:
            os.mkdir(id_dir, 0o700)
        except FileExistsError:
            if os.path.islink(id_dir) or not os.path.isdir(id_dir):
                raise FetchError("output folder is not a plain directory") from None
        staging = tempfile.mkdtemp(prefix=".partial-", dir=id_dir)
        try:
            _write_tree(staging, all_files, blobs)
            hashes = {p: ch.tree_hash(os.path.join(staging, *p.split("/"))) for p, _ in plan}
            os.rename(staging, dest)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        return {"id": src["id"], "repo": repo, "commit": commit, "license": src["license"],
                "dest": dest, "content_hash": hashes, "license_review": review,
                "note": "license check is a heuristic pre-filter; a human must approve this source"}
    except ch.ContentHashError as e:
        raise FetchError(f"content hash failed: {e}") from None
    except (OSError, ValueError, UnicodeError) as e:
        raise FetchError(f"local error: {type(e).__name__}") from None
    finally:
        os.umask(old_umask)
        shutil.rmtree(work, ignore_errors=True)


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Fetch a pinned upstream skill source into quarantine/.")
    ap.add_argument("sources")
    ap.add_argument("source_id")
    ap.add_argument("--out", default=os.path.join(HERE, "..", "quarantine"))
    a = ap.parse_args(argv)
    try:
        os.makedirs(a.out, mode=0o700, exist_ok=True)
        report = fetch(load_source(a.sources, a.source_id), os.path.abspath(a.out))
    except FetchError as e:
        print(f"quarantine-fetch: {cl.safe(str(e))}", file=sys.stderr)
        return 1
    except Exception as e:  # never print a traceback with upstream-derived data
        print(f"quarantine-fetch: unexpected {type(e).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
