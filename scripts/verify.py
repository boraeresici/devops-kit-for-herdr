#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Verify a library release before anything is installed from it (S3.2).

    verify.py --repo DIR --manifest release-manifest.json --bundle release-manifest.sigstore.json
              [--expect-release X.Y.Z] [--cosign PATH] [--state-dir DIR] [--allow-stale]
    verify.py --repo DIR --ci-presign          # CI, before signing: lock and library/ only

What is checked, in order; any failure stops with exit 1 and nothing is recorded:

1. Signature. The release workflow (.github/workflows/release.yml, tag push) signs a manifest of
   every file of the tag checkout with cosign keyless signing (GitHub OIDC). The identity is
   pinned exactly, never by pattern: that workflow at refs/tags/v<release>, the GitHub OIDC
   issuer, this repository, a push trigger, and the manifest's commit.
2. Tree. The checkout in --repo holds exactly the manifest's files with their sha256 (only the
   top-level .git is skipped, and git is never run). So library.lock, library/, the installer
   and the scripts are all covered. Stray files (an editor's backup, .DS_Store, __pycache__)
   are refused too: verify a clean checkout.
3. Lock. library.lock has the manifest's sha256, matches its schema and the cross-field rules
   (path == library/<profile>/<id>; unique ids, paths, hashes; nothing yanked; min_release <=
   release), and library/ holds exactly its skills with their content hashes.
4. Rollback and freshness. The newest release verified on this machine is kept in the state
   folder; an older one is refused, and so is the same release with a different manifest.
   A fresh machine has no record: pass --expect-release with the version you mean to install.
   A release older than 180 days is refused unless --allow-stale.

Trust: a verify.py from an unverified checkout can lie about itself. Use one you already trust
(from a release you verified before), or check the manifest with cosign by hand first; the
exact command is in docs/en/verify.md.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True  # a __pycache__ in the checkout would not match the manifest

import argparse  # noqa: E402
import datetime as dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
import content_hash as ch  # noqa: E402
import release_manifest as rm  # noqa: E402

REPO_SLUG = "boraeresici/devops-kit-for-herdr"
WORKFLOW = ".github/workflows/release.yml"
OIDC_ISSUER = "https://token.actions.githubusercontent.com"
LOCK = "library.lock"
MAX_LOCK_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_SEEN = 200
STALE_DAYS = 180
RELEASE_RE = re.compile(r"(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})")
# Environment cosign gets: no SIGSTORE_*/TUF_ROOT overrides of the trust root (review #6).
COSIGN_ENV = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
              "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR")


class Refused(Exception):
    pass


def shown(text: str, limit: int = 160) -> str:
    """Printable ASCII only: names and tool output must not drive the terminal (round 2 #N5)."""
    return "".join(c if " " <= c <= "~" else "?" for c in str(text))[:limit]


def release_tuple(s) -> tuple[int, int, int]:
    m = RELEASE_RE.fullmatch(s) if isinstance(s, str) else None
    if not m:
        raise Refused("invalid release number")
    return tuple(int(x) for x in m.groups())  # type: ignore[return-value]


def identity(release: str) -> str:
    return f"https://github.com/{REPO_SLUG}/{WORKFLOW}@refs/tags/v{release}"


def cosign_args(cosign: str, bundle: str, blob: str, release: str, commit: str) -> list[str]:
    """Exact identity, never a regex (THREAT_MODEL: a loose identity lets another repo sign)."""
    return [cosign, "verify-blob", "--bundle", bundle,
            "--certificate-identity", identity(release),
            "--certificate-oidc-issuer", OIDC_ISSUER,
            "--certificate-github-workflow-repository", REPO_SLUG,
            "--certificate-github-workflow-ref", f"refs/tags/v{release}",
            "--certificate-github-workflow-trigger", "push",
            "--certificate-github-workflow-sha", commit,
            blob]


def _no_dupes(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def read_json_file(path: str, limit: int, what: str) -> tuple[bytes, object]:
    try:
        st = os.lstat(path)
    except OSError:
        raise Refused(f"{what} not found: {path}")
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
        raise Refused(f"{what} is not a regular file of at most {limit} bytes")
    with open(path, "rb") as f:
        raw = f.read(limit + 1)
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_dupes)
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise Refused(f"{what} is not valid JSON ({shown(e, 80)})")
    return raw, doc


def check_schema(doc) -> None:
    try:
        import jsonschema
    except ImportError:
        raise Refused("python package jsonschema is required (see docs/en/verify.md)")
    if not hasattr(jsonschema, "Draft202012Validator"):
        raise Refused("jsonschema 4.x is required (see docs/en/verify.md)")
    with open(os.path.join(HERE, "..", "schemas", "library-lock.schema.json"), encoding="utf-8") as f:
        schema = json.load(f)
    try:
        errors = sorted(jsonschema.Draft202012Validator(schema).iter_errors(doc), key=lambda e: list(e.path))
    except RecursionError:
        raise Refused(f"{LOCK} is nested too deeply")
    if errors:
        where = "/".join(str(p) for p in errors[0].path) or "(top)"
        raise Refused(f"{LOCK} does not match the schema at {where}")


def check_lock(doc: dict) -> None:
    release = release_tuple(doc.get("release"))
    if "min_release" in doc and release_tuple(doc["min_release"]) > release:
        raise Refused("min_release is higher than release")
    yanked = doc.get("yanked", [])
    yanked_hashes = {y["content_hash"] for y in yanked if "content_hash" in y}
    yanked_pairs = {(y["id"], y["upstream_commit"]) for y in yanked if "id" in y and "upstream_commit" in y}
    seen: dict[str, set] = {"id": set(), "path": set(), "content_hash": set()}
    for s in doc.get("skills", []):
        if s["path"] != f"library/{s['profile']}/{s['id']}":
            raise Refused(f"skill {s['id']}: path is not library/<profile>/<id>")
        for k in seen:
            if s[k] in seen[k]:
                raise Refused(f"duplicate {k} in {LOCK}: {s[k]}")
            seen[k].add(s[k])
        if s["content_hash"] in yanked_hashes or (s["id"], s["upstream"]["commit"]) in yanked_pairs:
            raise Refused(f"skill {s['id']} is yanked")


def check_content(repo: str, doc: dict) -> None:
    lib = os.path.join(repo, "library")
    want = {s["path"]: s["content_hash"] for s in doc.get("skills", [])}
    found = set()
    if os.path.lexists(lib):
        if os.path.islink(lib) or not os.path.isdir(lib):
            raise Refused("library/ is not a plain folder")
        for profile in sorted(os.listdir(lib)):
            pp = os.path.join(lib, profile)
            if profile == ".gitkeep" and os.path.isfile(pp) and not os.path.islink(pp):
                continue
            if os.path.islink(pp) or not os.path.isdir(pp):
                raise Refused(f"unexpected entry in library/: {shown(profile, 80)}")
            skills = sorted(os.listdir(pp))
            if not skills:
                raise Refused(f"empty folder in library/: {shown(profile, 80)}")
            for skill in skills:
                sp = os.path.join(pp, skill)
                if os.path.islink(sp) or not os.path.isdir(sp):
                    raise Refused(f"unexpected entry in library/{shown(profile, 40)}/: {shown(skill, 80)}")
                found.add(f"library/{profile}/{skill}")
    if found - set(want):
        raise Refused(f"skill folder not in {LOCK}: {shown(sorted(found - set(want))[0])}")
    if set(want) - found:
        raise Refused(f"skill in {LOCK} is missing: {sorted(set(want) - found)[0]}")
    for path, h in sorted(want.items()):
        try:
            got = ch.tree_hash(os.path.join(repo, path))
        except Exception as e:  # content_hash refuses links, devices, odd modes
            raise Refused(f"{path}: cannot hash ({shown(e, 80)})")
        if got != h:
            raise Refused(f"{path}: content hash does not match {LOCK}")


def check_signature(cosign: str, bundle: str, raw: bytes, release: str, commit: str,
                    _test_extra: list[str] | None = None) -> None:
    if not (os.path.isfile(bundle) and not os.path.islink(bundle)):
        raise Refused(f"signature bundle not found: {bundle}")
    env = {k: os.environ[k] for k in COSIGN_ENV if k in os.environ}
    # cosign checks the exact bytes used below, from a private copy (no swap in between).
    with tempfile.TemporaryDirectory(prefix="hdk-verify-") as tmp:
        blob = os.path.join(tmp, "release-manifest.json")
        with open(blob, "wb") as f:
            f.write(raw)
        args = cosign_args(cosign, bundle, blob, release, commit)
        if _test_extra:  # tests only: an offline trusted root; never reachable from the CLI
            args = args[:-1] + _test_extra + args[-1:]
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=300, env=env)
        except (OSError, subprocess.SubprocessError) as e:
            raise Refused(f"cosign could not run ({str(e)[:80]})")
    if r.returncode != 0:
        tail = (r.stderr or r.stdout).strip().splitlines()[-1:] or [""]
        raise Refused(f"signature does not verify for release {release} at {commit[:12]}: {shown(tail[0], 200)}")


def check_tree(repo: str, manifest: dict) -> None:
    try:
        got = rm.walk(repo)
    except (OSError, rm.ManifestError, RecursionError) as e:
        raise Refused(f"cannot read the checkout: {shown(e)}")
    want = manifest["files"]
    extra, missing = sorted(set(got) - set(want)), sorted(set(want) - set(got))
    if extra:
        raise Refused(f"file not in the signed release: {shown(extra[0])} (verify a clean checkout)")
    if missing:
        raise Refused(f"file of the signed release is missing: {shown(missing[0])}")
    for k in sorted(want):
        if got[k] != want[k]:
            raise Refused(f"file differs from the signed release: {shown(k)}")


# --- rollback state ---------------------------------------------------------------------------

def state_path(state_dir: str) -> str:
    return os.path.join(state_dir, "release-state.json")


def open_state_dir(state_dir: str) -> int:
    """A real folder owned by us with mode 0700 (review #8); returns a locked fd for it."""
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    st = os.lstat(state_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise Refused(f"state folder is not a plain folder: {state_dir}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise Refused(f"state folder is owned by another user: {state_dir}")
    if st.st_mode & 0o077:
        raise Refused(f"state folder is readable or writable by others (chmod 700 {state_dir})")
    fd = os.open(state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX)
    except ImportError:
        pass
    return fd


def load_state(state_dir: str) -> dict:
    p = state_path(state_dir)
    if not os.path.lexists(p):
        return {"highest": None, "seen": {}}
    if os.path.islink(p) or not os.path.isfile(p):
        raise Refused(f"state file is not a regular file: {p}")
    try:
        with open(p, encoding="utf-8") as f:
            st = json.load(f)
        highest, seen = st.get("highest"), st.get("seen")
        if highest is not None:
            release_tuple(highest)
        if not (isinstance(seen, dict) and all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)
                                               for v in seen.values())):
            raise ValueError
        for k in seen:
            release_tuple(k)
        if seen and (highest is None or highest not in seen):
            raise ValueError
    except (OSError, ValueError, AttributeError, RecursionError, Refused):
        # A damaged state must not silently reset rollback protection.
        raise Refused(f"state file is damaged: {p} (inspect it; delete only if you know why)")
    return {"highest": highest, "seen": seen}


def check_rollback(st: dict, release: str, manifest_sha: str) -> None:
    if st["highest"] is not None and release_tuple(release) < release_tuple(st["highest"]):
        raise Refused(f"release {release} is older than {st['highest']} already verified here (rollback)")
    old = st["seen"].get(release)
    if old is not None and old != manifest_sha:
        raise Refused(f"release {release} was verified here before with different contents")


def save_state(state_dir: str, st: dict, release: str, manifest_sha: str) -> None:
    seen = dict(st["seen"])
    seen[release] = manifest_sha
    if len(seen) > MAX_SEEN:
        for k in sorted(seen, key=release_tuple)[:len(seen) - MAX_SEEN]:
            del seen[k]
    highest = max([release] + ([st["highest"]] if st["highest"] else []), key=release_tuple)
    fd, tmp = tempfile.mkstemp(dir=state_dir, prefix=".release-state-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"highest": highest, "seen": dict(sorted(seen.items()))}, f, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, state_path(state_dir))
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def default_state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "hdk")


def read_verified(repo: str, files: dict, rel: str, limit: int = 4 * 1024 * 1024) -> bytes:
    """A file of a verified checkout, read once without following links and checked against
    its signed sha256 (for files used after verify(): Fable S3.3 #2)."""
    want = files.get(rel)
    if not isinstance(want, str):
        raise Refused(f"{shown(rel)} is not part of the signed release")
    fd = os.open(os.path.join(repo, *rel.split("/")), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise Refused(f"{shown(rel)} is not a regular file")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            data += chunk
    finally:
        os.close(fd)
    if len(data) > limit or not want.endswith(":" + hashlib.sha256(data).hexdigest()):
        raise Refused(f"{shown(rel)} changed after verification")
    return data


def pinned_cosign() -> str:
    tools = os.environ.get("HDK_TOOLS") or os.path.join(os.path.expanduser("~"), ".local", "share", "hdk")
    return os.path.join(tools, "cosign", "bin", "cosign")


def check_lock_and_content(repo: str) -> tuple[bytes, dict]:
    raw, doc = read_json_file(os.path.join(repo, LOCK), MAX_LOCK_BYTES, LOCK)
    if not isinstance(doc, dict):
        raise Refused(f"{LOCK} is not a JSON object")
    check_schema(doc)
    check_lock(doc)
    check_content(repo, doc)
    return raw, doc


def check_fresh(doc: dict, allow_stale: bool) -> None:
    try:
        made = dt.datetime.fromisoformat(doc["generated_at"].replace("Z", "+00:00"))
    except ValueError:
        raise Refused("generated_at is not a date")
    if made.tzinfo is None:
        raise Refused("generated_at has no time zone")
    now = dt.datetime.now(dt.timezone.utc)
    if made > now + dt.timedelta(days=1):
        raise Refused("generated_at is in the future")
    age = (now - made).days
    if age > STALE_DAYS and not allow_stale:
        raise Refused(f"release is {age} days old (limit {STALE_DAYS}); look for a newer one or pass --allow-stale")


def verify(repo: str, manifest_path: str, bundle: str, cosign: str, state_dir: str,
           expect_release: str | None = None, allow_stale: bool = False,
           _test_extra: list[str] | None = None, record: bool = True) -> dict:
    repo = os.path.abspath(repo)
    mraw, manifest = read_json_file(manifest_path, MAX_MANIFEST_BYTES, "release manifest")
    try:
        rm.check_shape(manifest)
    except rm.ManifestError as e:
        raise Refused(str(e))
    release, commit = manifest["release"], manifest["commit"]
    if expect_release is not None and release != expect_release:
        raise Refused(f"manifest is for release {release}, expected {expect_release}")
    if not (cosign and os.path.isfile(cosign) and os.access(cosign, os.X_OK)):
        raise Refused(f"cosign not found at {cosign}; install it (docs/en/verify.md) or pass --cosign")
    check_signature(cosign, bundle, mraw, release, commit, _test_extra)
    check_tree(repo, manifest)
    lraw, lock = check_lock_and_content(repo)
    if hashlib.sha256(lraw).hexdigest() != manifest["lock_sha256"] or lock["release"] != release:
        raise Refused(f"{LOCK} does not belong to this signed release")
    check_fresh(lock, allow_stale)
    manifest_sha = hashlib.sha256(mraw).hexdigest()
    fd = open_state_dir(state_dir)
    try:
        st = load_state(state_dir)
        check_rollback(st, release, manifest_sha)
        if record:  # install.py --dry-run checks rollback but records nothing
            save_state(state_dir, st, release, manifest_sha)
    finally:
        os.close(fd)
    return {"release": release, "commit": commit, "skills": len(lock.get("skills", [])),
            "files": len(manifest["files"]), "manifest_sha256": manifest_sha,
            "lock": lock,  # the verified lock as parsed, for install.py (no second read)
            "manifest_files": dict(manifest["files"])}  # signed sha256 of every file, for read_verified()


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Verify a signed hdk library release.", allow_abbrev=False)
    ap.add_argument("--repo", default=os.path.join(HERE, ".."))
    ap.add_argument("--manifest", help="release-manifest.json from the GitHub release")
    ap.add_argument("--bundle", help="release-manifest.sigstore.json from the GitHub release")
    ap.add_argument("--expect-release", help="the version you mean to install (protects a fresh machine)")
    ap.add_argument("--cosign", help="cosign binary (default: the pinned install from install_cosign.sh)")
    ap.add_argument("--state-dir", default=default_state_dir())
    ap.add_argument("--allow-stale", action="store_true")
    ap.add_argument("--ci-presign", action="store_true",
                    help="CI before signing only: lock and library/, NOT a verification of a release")
    a = ap.parse_args(argv)
    try:
        if a.ci_presign:
            if a.manifest or a.bundle or a.expect_release or a.cosign or a.allow_stale:
                raise Refused("--ci-presign takes only --repo")
            _, lock = check_lock_and_content(os.path.abspath(a.repo))
            print(f"verify: CI pre-sign check passed for release {lock['release']} (this is not a "
                  "verification of a signed release)")
            return 0
        if not (a.manifest and a.bundle):
            raise Refused("--manifest and --bundle are required (both files are on the GitHub release)")
        cosign = a.cosign or pinned_cosign()
        print(f"verify: using cosign {cosign}", file=sys.stderr)
        r = verify(a.repo, a.manifest, a.bundle, cosign, a.state_dir, a.expect_release, a.allow_stale)
    except Refused as e:
        print(f"verify: REFUSED: {e}", file=sys.stderr)
        return 1
    except (OSError, RecursionError) as e:  # fail closed with a message, not a traceback
        print(f"verify: REFUSED: {shown(type(e).__name__)}: {shown(e)}", file=sys.stderr)
        return 1
    print(f"verify: OK release {r['release']} (commit {r['commit'][:12]}, {r['files']} files, "
          f"{r['skills']} skills); manifest sha256 {r['manifest_sha256']}")
    if a.expect_release is None:
        print("verify: note: without --expect-release a fresh machine cannot detect an old release",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
