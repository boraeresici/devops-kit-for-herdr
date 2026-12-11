# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Promote one human-approved, quarantined skill into library/ (S3.1).

    python3 scripts/promote.py --decision decision.json --scan scan.json --fetch fetch.json \
        --source-id ID --path UPSTREAM_PATH --reviewer NAME --prod-write yes|no [--notes TEXT] \
        [--profile P] [--sources sources.yaml] [--repo-root .] [--now RFC3339] [--replace]

Running this command IS the human approval: scores never gate anything. Fail closed (exit 1,
one sanitized line, no text from the skill) unless the decision allows approval, the LLM stage
really ran, all hashes and the commit agree, and the copied tree hashes to the approved value.
Effects: library/<profile>/<id>/ (copied with 0755/0644 only), library.lock (scan v2 block,
review block; `release` is untouched, S3.2 signs releases), THIRD_PARTY_NOTICES.md (one row),
REUSE.toml (one override annotation in a managed section).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from datetime import timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, os.path.join(HERE, "ci"))
import check_licenses as cl  # noqa: E402
import content_hash as ch  # noqa: E402
import decide as dc  # noqa: E402

ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
HASH_RE = re.compile(r"sha256-tree-v1:[0-9a-f]{64}")
NOTICE_FILE_RE = re.compile(r"notice(?:\.(?:txt|md|rst))?", re.I)
NO_NOTICE_PREFIX = "# No upstream NOTICE file"
MAX_NOTICE_BYTES = 256 * 1024
BAD_REVIEWER = re.compile("[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
BEGIN = "# BEGIN hdk library (managed by scripts/promote.py)"
END = "# END hdk library"
NOTICE_HEAD = ("# Third-party notices\n\nContent vendored under library/ keeps its upstream license.\n\n"
               "| Path | Upstream | Commit | License | Copyright |\n|---|---|---|---|---|\n")


class PromoteError(Exception):
    pass


def fail(msg: str):
    raise PromoteError(msg)


def _schema():
    try:
        from jsonschema import Draft202012Validator, FormatChecker
    except ImportError:
        fail("jsonschema>=4 is required (pip install 'jsonschema==4.*')")
    with open(os.path.join(HERE, "..", "schemas", "library-lock.schema.json"), encoding="utf-8") as f:
        schema = json.load(f)
    return schema, Draft202012Validator(schema, format_checker=FormatChecker())


def _load(path: str, what: str):
    try:
        return dc.load_json(path, what)
    except dc.DecideError as e:
        fail(str(e))


def check_inputs(a, decision, scan, fetch, now_s: str) -> dict:
    """All approval preconditions; returns the facts needed later."""
    for name, doc in (("decision", decision), ("scan result", scan), ("fetch report", fetch)):
        if not isinstance(doc, dict):
            fail(f"{name} must be a JSON object")
    if decision.get("outcome") not in ("review_detailed", "review_light") or decision.get("approval_allowed") is not True:
        fail("decision does not allow approval")
    if decision.get("source_id") != a.source_id or fetch.get("id") != a.source_id:
        fail("decision or fetch report is not for this source id")
    chash = decision.get("content_hash")
    hashes = fetch.get("content_hash")
    if not (isinstance(chash, str) and HASH_RE.fullmatch(chash) and isinstance(hashes, dict)):
        fail("content hash missing or malformed")
    if a.path not in hashes:
        fail("path not in fetch report")
    if not (scan.get("content_hash") == chash == hashes[a.path]):
        fail("content hash mismatch between decision, scan and fetch report")
    up = decision.get("upstream") if isinstance(decision.get("upstream"), dict) else {}
    commit = fetch.get("commit")
    if not (isinstance(commit, str) and up.get("commit") == commit and up.get("repo") == fetch.get("repo")
            and isinstance(up.get("paths"), list) and a.path in up["paths"]):
        fail("upstream mismatch between decision and fetch report")
    if decision.get("license") != fetch.get("license"):
        fail("license mismatch between decision and fetch report")
    stages = scan.get("stages") if isinstance(scan.get("stages"), dict) else {}
    llm = stages.get("llm") if isinstance(stages.get("llm"), dict) else {}
    tool = llm.get("tool") if isinstance(llm.get("tool"), dict) else {}
    dstages = decision.get("stages") if isinstance(decision.get("stages"), dict) else {}
    reasons = decision.get("reasons") if isinstance(decision.get("reasons"), list) else None
    flags = decision.get("flags") if isinstance(decision.get("flags"), dict) else None
    if (llm.get("complete") is not True or tool.get("mode") != "llm" or reasons is None or flags is None
            or "llm_stage_missing" in reasons or "llm_required" in reasons or flags.get("llm_stage_missing") is not False
            or (dstages.get("llm") or {}).get("status") != "complete"):
        fail("the LLM scan stage did not run to completion")
    if (flags.get("prod_write") is not False or flags.get("requires_hardware_approval") is not False
            or "prod_write" in reasons) and a.prod_write != "yes":
        fail("decision flags production write or hardware approval: pass --prod-write yes to acknowledge")
    if a.notes is not None and not re.fullmatch(r"[^\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]{1,1000}", a.notes):
        fail("notes must be plain printable text, 1-1000 characters")
    r = a.reviewer
    if not r or r != r.strip() or len(r) > 100 or BAD_REVIEWER.search(r) or not r.isprintable():
        fail("reviewer must be plain printable text, 1-100 characters")
    sskill, sshare = (stages.get(k) or {} for k in ("skillspector", "skillshare"))
    st, sh = sskill.get("tool") or {}, sshare.get("tool") or {}
    # Recorded by the scan itself (scan_static); never taken from the promoting user's environment.
    provider, model = tool.get("provider"), tool.get("model")
    if provider not in ("anthropic", "openrouter") or not (isinstance(model, str)
                                                          and re.fullmatch(r"[A-Za-z0-9_./-]{1,100}", model)):
        fail("LLM provider/model missing from the scan result")
    skill_id = a.path.rsplit("/", 1)[-1]
    if not ID_RE.fullmatch(skill_id):
        fail("skill folder name is not a valid id (a-z, 0-9, -); rename it via sources")
    return {"hash": chash, "commit": commit, "id": skill_id, "scan": {
        "pipeline": scan.get("pipeline"), "skillspector": {"tag": st.get("tag"), "commit": st.get("commit")},
        "skillshare": {"tag": sh.get("tag")}, "llm": {"provider": provider, "model": model},
        "decision": {"outcome": decision["outcome"], "policy_version": decision.get("policy_version"),
                     "document_sha256": _sha256_file(a.decision)},
        "complete": True, "scanned_at": decision.get("evaluated_at") or now_s}}


def _sha256_file(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def pick_profile(a, root: str, schema: dict) -> str:
    allowed = schema["properties"]["skills"]["items"]["properties"]["profile"]["enum"]
    profile = a.profile
    if profile is None:
        sources = a.sources or os.path.join(root, "sources.yaml")
        try:
            import yaml
            with open(sources, "rb") as f:
                doc = yaml.safe_load(f)
            entries = [s for s in doc["sources"] if s.get("id") == a.source_id]
            profile = entries[0]["profile"]
        except Exception:
            fail("profile not found in sources; pass --profile")
    if profile not in allowed:
        fail("profile is not allowed")
    return profile


def copy_skill(src: str, dst: str) -> None:
    """Copies regular files and directories only; keeps just the executable bit."""
    st = os.lstat(src)
    if not stat.S_ISDIR(st.st_mode):
        fail("quarantined skill is not a plain directory")
    os.mkdir(dst, 0o755)
    for name in sorted(os.listdir(src)):
        try:
            ch.check_name(name)
        except ch.ContentHashError:
            fail("quarantined skill has a name that is not allowed")
        s, d = os.path.join(src, name), os.path.join(dst, name)
        m = os.lstat(s)
        if stat.S_ISDIR(m.st_mode):
            copy_skill(s, d)
        elif stat.S_ISREG(m.st_mode):
            if m.st_size > ch.MAX_FILE_BYTES:
                fail("quarantined skill has a file that is too large")
            fd = os.open(s, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as fin, open(os.open(d, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fout:
                shutil.copyfileobj(fin, fout)
            os.chmod(d, 0o755 if m.st_mode & 0o111 else 0o644)
        else:
            fail("quarantined skill has a symlink or special file")


def write_atomic(path: str, text: str) -> None:
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=os.path.dirname(path) or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def clean(s: str, limit: int) -> str:
    s = re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in s)).replace("|", "/").strip()
    return s[:limit].strip()


def new_lock(text: str | None, entry: dict, a, now_s: str, validator) -> str:
    if text is None:
        lock = {"version": 1, "release": "0.0.0", "generated_at": now_s, "skills": []}
    else:
        try:
            lock = json.loads(text)
        except ValueError:
            fail("library.lock is not valid JSON")
        if not isinstance(lock, dict) or any(True for _ in validator.iter_errors(lock)):
            fail("existing library.lock does not match the schema")
    yanked = lock.get("yanked", [])
    # A yank names a content hash, or an id at one upstream commit (schema); a fixed later
    # version of the same skill is not blocked by an old yank.
    if any(y.get("content_hash") == entry["content_hash"]
           or (y.get("id") == entry["id"] and y.get("upstream_commit") == entry["upstream"]["commit"])
           for y in yanked):
        fail("skill id or content hash is yanked")
    others = [s for s in lock["skills"] if s["id"] != entry["id"]]
    old = [s for s in lock["skills"] if s["id"] == entry["id"]]
    if old and not a.replace:
        fail("skill already in library.lock (use --replace)")
    if old and old[0]["path"] != entry["path"]:
        fail("skill exists under another profile; remove it first")
    if any(s["content_hash"] == entry["content_hash"] for s in others):
        fail("another skill already has this content hash")
    lock["skills"] = sorted(others + [entry], key=lambda s: s["path"])
    lock["generated_at"] = now_s
    errors = list(validator.iter_errors(lock))
    if errors:
        fail(f"resulting library.lock would be invalid ({len(errors)} schema error(s))")
    return json.dumps(lock, indent=2, sort_keys=True) + "\n"


def new_notices(text: str | None, path: str, row: list[str]) -> str:
    lines = (text if text is not None else NOTICE_HEAD).splitlines()
    line = "| " + " | ".join([path] + row) + " |"
    lines = [ln for ln in lines if not ln.startswith("| _(empty")]  # placeholder row of the template
    idx = [i for i, ln in enumerate(lines) if ln.startswith("|") and ln.split("|")[1].strip() == path]
    if idx:
        lines[idx[0]] = line
    else:
        table = [i for i, ln in enumerate(lines) if ln.startswith("|")]
        lines.insert(table[-1] + 1 if table else len(lines), line)
        if not table:
            lines[-1:-1] = NOTICE_HEAD.splitlines()[-2:]
    return "\n".join(lines) + "\n"


def new_reuse(text: str | None, path: str, lic: str, copyright_: str, *, extra_path: str | None = None) -> str:
    text = "version = 1\n" if text is None else text
    q = lambda s: json.dumps(s)  # noqa: E731  (JSON strings are valid TOML basic strings)
    def mkblock(p: str) -> str:
        return (f"[[annotations]]\npath = {q(p)}\nprecedence = \"override\"\n"
                f"SPDX-FileCopyrightText = {q(copyright_)}\nSPDX-License-Identifier = {q(lic)}\n")
    b, e = text.find(BEGIN), text.find(END)
    if (b < 0) != (e < 0) or (b >= 0 and e < b):
        fail("REUSE.toml has a broken managed section")
    entries = {path + "/**": mkblock(path + "/**")}
    if extra_path:
        entries[extra_path] = mkblock(extra_path)
    if b < 0:
        body_out = "\n".join(entries[k] for k in sorted(entries))
        return text.rstrip("\n") + f"\n\n{BEGIN}\n{body_out}{END}\n"
    body = text[b + len(BEGIN):e]
    blocks = {}
    for chunk in re.split(r"(?m)^(?=\[\[annotations\]\])", body):
        m = re.search(r'(?m)^path = "([^"\n]*)"', chunk)
        if m:
            blocks[m.group(1)] = chunk.strip("\n") + "\n"
    blocks.update(entries)
    return text[:b] + BEGIN + "\n" + "\n".join(blocks[k] for k in sorted(blocks)) + END + text[e + len(END):]


def read_upstream_notice(path: str) -> str:
    try:
        st = os.lstat(path)
    except OSError:
        fail("upstream NOTICE file not found")
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_NOTICE_BYTES:
        fail("upstream NOTICE must be a regular file of at most 256 KiB")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as f:
        raw = f.read(MAX_NOTICE_BYTES + 1)
    if len(raw) > MAX_NOTICE_BYTES:
        fail("upstream NOTICE is too large")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        fail("upstream NOTICE must be valid UTF-8")
    if not text.strip():
        fail("upstream NOTICE file is empty")
    return text.rstrip("\n") + "\n"


def promote(a) -> str:
    schema, validator = _schema()
    root = os.path.abspath(a.repo_root)
    now = dc.parse_time(a.now) if a.now else dc.datetime.now(timezone.utc)
    if now is None:
        fail("--now is not an RFC3339 time")
    now_s = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    decision, scan, fetch = (_load(p, n) for p, n in ((a.decision, "decision"), (a.scan, "scan result"),
                                                      (a.fetch, "fetch report")))
    facts = check_inputs(a, decision, scan, fetch, now_s)
    profile, sid = pick_profile(a, root, schema), facts["id"]
    rel = f"library/{profile}/{sid}"
    dest = os.path.join(root, *rel.split("/"))
    dest_exists = os.path.lexists(dest)
    if dest_exists and not a.replace:
        fail("destination already exists (use --replace)")
    entry = {"id": sid, "profile": profile, "path": rel,
             "upstream": {"repo": fetch["repo"], "commit": facts["commit"], "path": a.path},
             "license": fetch["license"], "content_hash": facts["hash"], "scan": facts["scan"],
             "review": dict({"reviewer": a.reviewer, "reviewed_at": now_s, "prod_write": a.prod_write == "yes"},
                            **({"notes": a.notes} if a.notes else {}))}
    if not os.path.isfile(os.path.join(root, "LICENSES", f"{fetch['license']}.txt")):
        # The skill folder stays the exact approved tree, so the licence text lives in LICENSES/.
        fail(f"LICENSES/{fetch['license']}.txt is missing (add it with: reuse download {fetch['license']})")
    src = os.path.join(str(fetch.get("dest")), *a.path.split("/"))
    own_notice = os.path.isdir(src) and any(
        NOTICE_FILE_RE.fullmatch(n) and os.path.isfile(os.path.join(src, n)) for n in os.listdir(src)
    )
    up_notice = getattr(a, "upstream_notice", None)
    no_notice = bool(getattr(a, "no_upstream_notice", False))
    if up_notice and no_notice:
        fail("pass either --upstream-notice or --no-upstream-notice, not both")
    notice_rel: str | None = None
    notice_text: str | None = None
    if up_notice:
        notice_rel = f"notices/{sid}.txt"
        notice_text = read_upstream_notice(up_notice)
    elif fetch["license"] == "Apache-2.0" and not own_notice:
        if not no_notice:
            fail("Apache-2.0 skill has no NOTICE file; pass --upstream-notice PATH or --no-upstream-notice")
        notice_rel = f"notices/{sid}.txt"
        notice_text = f"{NO_NOTICE_PREFIX} in {fetch['repo']} at {facts['commit']}\n"
    lock_p, notes_p, reuse_p = (os.path.join(root, n) for n in ("library.lock", "THIRD_PARTY_NOTICES.md", "REUSE.toml"))
    old_texts = [_read(p) for p in (lock_p, notes_p, reuse_p)]
    review = fetch.get("license_review") if isinstance(fetch.get("license_review"), list) else []
    lines = []
    for e in review:
        for c in (e.get("copyright") or []) if isinstance(e, dict) and isinstance(e.get("copyright"), list) else []:
            c = clean(c, 200) if isinstance(c, str) else ""
            if c and c not in lines:
                lines.append(c)
    holder = clean("; ".join(lines), 300) or clean(f"upstream authors of {fetch['repo']}", 300)
    new_texts = [new_lock(old_texts[0], entry, a, now_s, validator),
                 new_notices(old_texts[1], rel, [fetch["repo"], facts["commit"][:12], fetch["license"], holder]),
                 new_reuse(old_texts[2], rel, fetch["license"], holder, extra_path=notice_rel)]
    # --- copy, verify, swap in ---
    library = os.path.join(root, "library")
    os.makedirs(library, exist_ok=True)
    stage = tempfile.mkdtemp(prefix=".promote-", dir=library)
    old_aside = None
    try:
        staged = os.path.join(stage, sid)
        copy_skill(src, staged)
        try:
            actual = ch.tree_hash(staged)
        except ch.ContentHashError:
            fail("staged copy cannot be hashed")
        if actual != facts["hash"]:
            fail("content changed since approval (hash mismatch after copy)")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        if dest_exists:
            old_aside = os.path.join(stage, "old")
            os.rename(dest, old_aside)
        os.rename(staged, dest)
        written = []
        targets = [(lock_p, new_texts[0], old_texts[0]),
                   (notes_p, new_texts[1], old_texts[1]),
                   (reuse_p, new_texts[2], old_texts[2])]
        if notice_rel is not None and notice_text is not None:
            notice_p = os.path.join(root, *notice_rel.split("/"))
            os.makedirs(os.path.dirname(notice_p), exist_ok=True)
            targets.append((notice_p, notice_text, _read(notice_p)))
        try:
            for p, t, old in targets:
                write_atomic(p, t)
                written.append((p, old))
        except BaseException:
            for p, old in written:
                if old is None:
                    os.unlink(p)
                else:
                    write_atomic(p, old)
            shutil.rmtree(dest, ignore_errors=True)
            if old_aside:
                os.rename(old_aside, dest)
            raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    return f"promoted {sid} -> {rel} ({facts['hash']})"


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Promote one approved, quarantined skill into library/.")
    ap.add_argument("--decision", required=True)
    ap.add_argument("--scan", required=True)
    ap.add_argument("--fetch", required=True)
    ap.add_argument("--source-id", required=True)
    ap.add_argument("--path", required=True)
    ap.add_argument("--reviewer", required=True)
    ap.add_argument("--notes", help="review notes for library.lock (plain text, at most 1000 characters)")
    ap.add_argument("--prod-write", required=True, choices=["yes", "no"])
    ap.add_argument("--profile")
    ap.add_argument("--sources", help="sources file (YAML) to read the profile from; default <repo-root>/sources.yaml")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--now")
    ap.add_argument("--replace", action="store_true")
    ap.add_argument("--upstream-notice", help="upstream repo root NOTICE file to carry into notices/<id>.txt")
    ap.add_argument("--no-upstream-notice", action="store_true",
                    help="confirm an Apache-2.0 upstream repo has no NOTICE file")
    a = ap.parse_args(argv)
    try:
        print(promote(a))
    except PromoteError as e:
        print(f"promote: {cl.safe(str(e))}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"promote: {type(e).__name__}", file=sys.stderr)
        return 1
    except Exception as e:  # no traceback with skill-derived data
        print(f"promote: unexpected {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
