#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Install library skills into skillshare, only from a verified release (S3.3).

    install.py --profile core[,kubernetes] --expect-release X.Y.Z \\
               --manifest release-manifest.json --bundle release-manifest.sigstore.json
               [--repo DIR] [--skillshare PATH] [--dry-run]

1. Verify the release in this process (scripts/verify.py: signature, whole tree, lock,
   rollback). Nothing is installed from a release that does not verify. --dry-run verifies
   but records nothing.
2. Pick the lock's skills of the requested profiles.
3. Before skillshare runs at all, prepare every skill: copy it into a staging folder inside the
   0700 state folder, check the copy against the verified content hash, and add a LICENSE
   built from files read back against their signed sha256 (LICENSES/<id>.txt and
   THIRD_PARTY_NOTICES.md), plus HDK-PROVENANCE.txt.
4. Install each copy with skillshare in global mode, under the group hdk_devops (a GitHub owner
   name cannot contain an underscore, so "hdk_devops/<id>" is never fetched from GitHub). Never with
   --force, so skillshare's own audit can still block. A skill already there is replaced only
   if it is exactly what hdk installed (same source folder, same file digest); it is moved
   aside first and put back if the new install fails.
5. Compare the installed folder with the copy, file by file, and record source and digest.

No git command runs in the checkout (its .git is not covered by the signature). The staging
copy is deleted afterwards and its path lies in a folder only you can write, so `skillshare
update` cannot reinstall these skills from anywhere: upgrade with a newly verified release.
Run `skillshare sync` yourself to deploy to targets.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True  # keep the verified checkout clean

import argparse  # noqa: E402
import datetime as dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "lib"))
import content_hash as ch  # noqa: E402
import release_manifest as rm  # noqa: E402
import verify as v  # noqa: E402

GROUP = "hdk_devops"
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
# Exact licence/notice file names only (Fable S3.3 round 2 N6): LICENSE, LICENSE.txt, NOTICE.md, ...
LICENSE_FILE = re.compile(r"(?:un)?licen[cs]e(?:\.(?:txt|md|rst))?|copying(?:\.(?:txt|md))?", re.I)
NOTICE_FILE = re.compile(r"notice(?:\.(?:txt|md|rst))?", re.I)
NO_NOTICE_PREFIX = "# No upstream NOTICE file"
# What skillshare gets from our environment: no SKILLSHARE_CONFIG or other overrides (Fable S3.3 #5).
SKILLSHARE_ENV = ("PATH", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "TMPDIR", "LANG", "LC_ALL", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY",
                  "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "NO_COLOR")


class InstallError(Exception):
    pass


def select(lock: dict, profiles: list[str]) -> list[dict]:
    if not profiles:
        raise InstallError("no profile given")
    known = {s["profile"] for s in lock.get("skills", [])}
    unknown = [p for p in profiles if p not in known]
    if unknown:
        raise InstallError(f"profile not in release {lock['release']}: {v.shown(unknown[0])} "
                           f"(available: {', '.join(sorted(known)) or 'none'})")
    return sorted((s for s in lock["skills"] if s["profile"] in profiles), key=lambda s: s["id"])


def copy_tree(src: str, dst: str) -> None:
    """Regular files and folders only, any execute bit kept, opened without following links."""
    st = os.lstat(src)
    if not stat.S_ISDIR(st.st_mode):
        raise InstallError(f"not a plain folder: {v.shown(src)}")
    os.mkdir(dst, 0o700)
    for name in sorted(os.listdir(src)):
        ch.check_name(name)
        s, d = os.path.join(src, name), os.path.join(dst, name)
        m = os.lstat(s)
        if stat.S_ISDIR(m.st_mode):
            copy_tree(s, d)
        elif stat.S_ISREG(m.st_mode):
            fd = os.open(s, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(fd, "rb") as fin, open(os.open(d, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as fo:
                shutil.copyfileobj(fin, fo)
            os.chmod(d, 0o755 if m.st_mode & 0o111 else 0o644)
        else:
            raise InstallError(f"symlink or special file: {v.shown(s)}")
    os.chmod(dst, 0o755)


def notices(data: bytes) -> dict[str, str]:
    """Copyright column of THIRD_PARTY_NOTICES.md (signed bytes), by skill path."""
    out = {}
    for line in data.decode("utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) == 5 and cells[0].startswith("library/"):
            out[cells[0]] = cells[4]
    return out


def add_license(skill: dict, copy: str, copyrights: dict[str, str], texts: dict[str, str],
                notice_text: str | None = None) -> None:
    """Always LICENSE.hdk (copyright line + licence text), HDK-PROVENANCE.txt, and NOTICE.hdk
    when an upstream NOTICE file is carried outside the skill folder."""
    own = {n for n in os.listdir(copy) if os.path.isfile(os.path.join(copy, n))}
    has_own_notice = any(NOTICE_FILE.fullmatch(n) for n in own)
    if skill["license"] == "Apache-2.0" and not has_own_notice and notice_text is None:
        raise InstallError(f"{skill['path']}: Apache-2.0 skill without its own NOTICE or signed notices/<id>.txt")
    holder = copyrights.get(skill["path"], "")
    if not re.match(r"(?i)(copyright\b|\(c\)|©)", holder):
        raise InstallError(f"{skill['path']}: no copyright line in THIRD_PARTY_NOTICES.md")
    body = "\n".join(ln for ln in texts[skill["license"]].splitlines() if "<year>" not in ln and "<copyright" not in ln)
    to_write = [
        ("LICENSE.hdk", f"{holder}\n\n{body.strip()}\n"),
        ("HDK-PROVENANCE.txt", f"Installed by hdk from a verified release.\nUpstream: "
         f"{skill['upstream']['repo']}\nCommit: {skill['upstream']['commit']}\nPath: "
         f"{skill['upstream']['path']}\nLicence: {skill['license']} (see LICENSE.hdk)\n"
         f"Content hash: {skill['content_hash']}\n"),
    ]
    if notice_text is not None and not has_own_notice:
        stripped = notice_text.strip()
        if stripped and not stripped.startswith(NO_NOTICE_PREFIX):
            to_write.append(("NOTICE.hdk", notice_text.rstrip("\n") + "\n"))
    for name, text in to_write:
        if name in own:
            raise InstallError(f"{skill['path']}: already has a file named {name}")
        with open(os.path.join(copy, name), "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(os.path.join(copy, name), 0o644)


def skillshare_env() -> dict:
    return {k: os.environ[k] for k in SKILLSHARE_ENV if k in os.environ}


def skillshare_source(skillshare: str) -> str:
    """The global source folder as skillshare itself sees it (Fable S3.3 round 2 N1, N3)."""
    try:
        r = subprocess.run([skillshare, "status", "--global", "--json"], capture_output=True, text=True,
                           timeout=120, env=skillshare_env(), cwd=os.path.expanduser("~"))
        path = json.loads(r.stdout)["source"]["path"]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as e:
        raise InstallError(f"cannot ask skillshare for its source folder ({v.shown(e)}); "
                           "run `skillshare init` first")
    if r.returncode != 0 or not isinstance(path, str) or not os.path.isabs(path):
        raise InstallError("skillshare reported no usable source folder")
    return os.path.realpath(path)


def digest(folder: str) -> str:
    return hashlib.sha256(json.dumps(rm.walk(folder, skip_git=False), sort_keys=True).encode()).hexdigest()


class Record:
    """installed.json in the state folder, guarded by install.lock (Fable S3.3 #9)."""

    def __init__(self, state_dir: str):
        self.dir = state_dir
        self.path = os.path.join(state_dir, "installed.json")
        self.lock_fd = os.open(os.path.join(state_dir, "install.lock"),
                               os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            import fcntl
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX)
        except ImportError:
            pass
        self.data = self._load()

    def _load(self) -> dict:
        if not os.path.lexists(self.path):
            return {}
        if os.path.islink(self.path) or not os.path.isfile(self.path):
            raise InstallError(f"install record is not a regular file: {self.path}")
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            if not (isinstance(d, dict) and all(ID_RE.fullmatch(k) and isinstance(x, dict) for k, x in d.items())):
                raise ValueError
            return d
        except (OSError, ValueError):
            raise InstallError(f"install record is damaged: {self.path}")

    def save(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".installed-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=2, sort_keys=True)
                f.write("\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def close(self) -> None:
        os.close(self.lock_fd)


def run_skillshare(skillshare: str, copy: str, sid: str) -> None:
    args = [skillshare, "install", copy, "--global", "--into", GROUP, "--name", sid, "--json"]
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=300, env=skillshare_env(),
                           cwd=os.path.dirname(copy))
    except (OSError, subprocess.SubprocessError) as e:
        raise InstallError(f"skillshare could not run: {v.shown(e)}")
    try:
        out = json.loads(r.stdout)
    except ValueError:
        out = None
    if not isinstance(out, dict):
        out = {}
    if r.returncode != 0 or sid not in (out.get("skills") or []) or out.get("failed") or out.get("error"):
        why = out.get("error") or (r.stderr.strip().splitlines() or ["no output"])[-1]
        raise InstallError(f"skillshare did not install {sid}: {v.shown(why, 300)}")


def install(a) -> list[str]:
    try:
        r = v.verify(a.repo, a.manifest, a.bundle, a.cosign or v.pinned_cosign(), a.state_dir,
                     a.expect_release, a.allow_stale, record=not a.dry_run)
        if r.get("stale_warning"):
            print(f"install: WARNING: {r['stale_warning']}", file=sys.stderr)
        notes_bytes = v.read_verified(a.repo, r["manifest_files"], "THIRD_PARTY_NOTICES.md")
    except v.Refused as e:
        raise InstallError(f"release does not verify: {e}")
    lock, repo = r["lock"], os.path.abspath(a.repo)
    skills = select(lock, [p.strip() for p in a.profile.split(",") if p.strip()])
    texts = {}
    for lic in sorted({s["license"] for s in skills}):
        try:
            texts[lic] = v.read_verified(repo, r["manifest_files"], f"LICENSES/{lic}.txt").decode("utf-8")
        except (v.Refused, OSError, UnicodeDecodeError) as e:
            raise InstallError(f"licence text for {lic}: {v.shown(e)}")
    skill_notices: dict[str, str] = {}
    for s in skills:
        nrel = f"notices/{s['id']}.txt"
        if nrel in r["manifest_files"]:
            try:
                skill_notices[s["id"]] = v.read_verified(repo, r["manifest_files"], nrel, limit=256 * 1024).decode("utf-8")
            except (v.Refused, OSError, UnicodeDecodeError) as e:
                raise InstallError(f"upstream notice for {s['id']}: {v.shown(e)}")
    try:
        copyrights = notices(notes_bytes)
    except UnicodeDecodeError:
        raise InstallError("THIRD_PARTY_NOTICES.md is not UTF-8")
    source = skillshare_source(a.skillshare) if not a.dry_run or a.skillshare else None
    rec = Record(a.state_dir)
    try:
        return _install(a, lock, repo, skills, texts, copyrights, source, rec, skill_notices)
    finally:
        rec.close()


def _install(a, lock, repo, skills, texts, copyrights, source, rec, skill_notices=None) -> list[str]:
    skill_notices = skill_notices or {}
    done = []
    # Staging inside the 0700, owner-checked state folder: skillshare records this path as the
    # source, and nobody else can re-create it there (Fable S3.3 #1).
    with tempfile.TemporaryDirectory(dir=a.state_dir, prefix="staging-") as tmp:
        os.chmod(tmp, 0o700)
        plan = []
        for s in skills:  # prepare everything before skillshare runs at all (Fable S3.3 #6)
            copy = os.path.join(tmp, s["id"])
            if not os.path.isabs(copy):
                raise InstallError("state folder must be an absolute path")
            try:
                copy_tree(os.path.join(repo, s["path"]), copy)
                if ch.tree_hash(copy) != s["content_hash"]:
                    raise InstallError(f"{s['path']}: copy does not match the verified content hash")
                add_license(s, copy, copyrights, texts, notice_text=skill_notices.get(s["id"]))
                want = digest(copy)
            except (ch.ContentHashError, rm.ManifestError) as e:
                raise InstallError(f"{s['path']}: {v.shown(e)}")
            dest = os.path.join(source, GROUP, s["id"]) if source else None
            old = rec.data.get(s["id"])
            replace = False
            if dest and os.path.lexists(dest):
                ours = (isinstance(old, dict) and old.get("source") == source and not os.path.islink(dest)
                        and os.path.isdir(dest) and _safe_digest(dest) == old.get("digest"))
                if not ours:
                    raise InstallError(f"{GROUP}/{s['id']} exists in skillshare and is not exactly what hdk "
                                       "installed (changed, or added by hand); move it away first")
                replace = True
            plan.append((s, copy, dest, want, replace))
        if a.dry_run:
            return [f"would install {GROUP}/{s['id']} ({'replace' if rep else 'new'})"
                    for s, _, _, _, rep in plan]
        for s, copy, dest, want, replace in plan:
            aside = None
            if replace:  # never --force: skillshare's audit must be able to block (Fable S3.3 #3)
                aside = os.path.join(tempfile.mkdtemp(dir=a.state_dir, prefix=f"replaced-{s['id']}-"), s["id"])
                shutil.move(dest, aside)
            try:
                run_skillshare(a.skillshare, copy, s["id"])
                if _safe_digest(dest) != want:
                    raise InstallError(f"installed {GROUP}/{s['id']} differed from the verified copy")
            except BaseException as e:
                moved = _reject(a.state_dir, dest, s["id"])
                if aside:
                    shutil.move(aside, dest)  # put the previous verified install back
                    shutil.rmtree(os.path.dirname(aside), ignore_errors=True)
                if isinstance(e, InstallError) and moved:
                    raise InstallError(f"{e}; what skillshare left was moved to {moved}"
                                       + ("; the previous version is back" if aside else ""))
                raise
            rec.data[s["id"]] = {"release": lock["release"], "content_hash": s["content_hash"],
                                 "profile": s["profile"], "source": source, "digest": want}
            rec.save()  # before the old copy goes, so a failed save leaves a recoverable state
            if aside:
                shutil.rmtree(os.path.dirname(aside), ignore_errors=True)
            done.append(f"{'replaced' if replace else 'installed'} {GROUP}/{s['id']} from release {lock['release']}")
    return done


def _reject(state_dir: str, dest: str, sid: str) -> str | None:
    """Take whatever is at dest out of skillshare's source (Fable S3.3 round 2 N4, N5)."""
    if os.path.islink(dest):
        os.unlink(dest)
        return "nowhere (it was a symlink and was removed)"
    if not os.path.lexists(dest):
        return None
    target = os.path.join(tempfile.mkdtemp(dir=state_dir, prefix=f"rejected-{sid}-"), sid)
    shutil.move(dest, target)
    return target


def _safe_digest(folder: str) -> str | None:
    try:
        if os.path.islink(folder) or not os.path.isdir(folder):
            return None
        return digest(folder)
    except (OSError, rm.ManifestError, RecursionError):
        return None


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Install verified hdk library skills into skillshare.",
                                 allow_abbrev=False)
    ap.add_argument("--profile", required=True, help="comma-separated, e.g. core,kubernetes")
    ap.add_argument("--repo", default=os.path.join(HERE, ".."))
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--expect-release", required=True)
    ap.add_argument("--cosign")
    ap.add_argument("--skillshare", default=shutil.which("skillshare"))
    ap.add_argument("--state-dir", default=v.default_state_dir())
    ap.add_argument("--allow-stale", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="verify and show the plan; record nothing")
    a = ap.parse_args(argv)
    a.state_dir = os.path.abspath(a.state_dir)  # skillshare must get absolute paths (round 2 N8)
    if not a.dry_run and not (a.skillshare and os.path.isabs(a.skillshare) and os.access(a.skillshare, os.X_OK)):
        print("install: skillshare not found (pass --skillshare /full/path)", file=sys.stderr)
        return 1
    if not a.dry_run:
        print(f"install: using skillshare {a.skillshare}", file=sys.stderr)
    try:
        for line in install(a):
            print(f"install: {line}")
    except (InstallError, OSError) as e:
        print(f"install: STOPPED: {v.shown(e, 400)}", file=sys.stderr)
        return 1
    if not a.dry_run:
        print("install: done; run `skillshare sync` to deploy to your targets")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
