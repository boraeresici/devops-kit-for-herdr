#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Release manifest: every file of a release checkout with its sha256 (S3.2).

The release workflow builds it from the fresh tag checkout and signs it; verify.py walks the
user's checkout with the same walker and requires an exact match. So the signature covers the
installer, scripts, profiles and library, not only library.lock (Fable review S3.2 #1), and
verification needs no git (a hostile .git/config cannot run code: review #2).

Entries: "f:<0|1>:<sha256>" for a regular file (1 = owner-executable). Only the top-level .git
is skipped; nothing may run git in a verified checkout afterwards. Symlinks, devices and other
odd entries are refused (see walk). Anything not listed, such as a __pycache__ the release did
not ship, is a mismatch. Folders are implied by their files.

    release_manifest.py --repo DIR --release X.Y.Z --commit SHA --out FILE   (CI only)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys

VERSION = 1
MAX_FILES = 20000
MAX_FILE_BYTES = 64 * 1024 * 1024
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
RELEASE_RE = re.compile(r"(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})")


class ManifestError(Exception):
    pass


def _sha256_fd(fd: int) -> str:
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            return h.hexdigest()
        total += len(chunk)
        if total > MAX_FILE_BYTES:
            raise ManifestError("file too large")
        h.update(chunk)


NAME_RE = re.compile(r"[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,254}|\.[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,253}")
MAX_DEPTH = 32


def walk(repo: str, skip_git: bool = True) -> dict[str, str]:
    """Entries of every file under repo except the top-level .git, keyed by '/'-joined path.

    Refused (S3.2 round 2): symlinks (their targets would not be covered), names outside
    portable ASCII (no control characters, no NFC/NFD ambiguity), names that collide when case
    is ignored (macOS), hardlinked files, setuid/setgid/sticky bits, and deeper than MAX_DEPTH."""
    out: dict[str, str] = {}
    root = os.path.abspath(repo)

    def visit(dirpath: str, rel: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise ManifestError(f"{ascii(rel)}: folders nested too deeply")
        try:
            names = sorted(os.listdir(dirpath))
        except OSError as e:
            raise ManifestError(f"cannot list {ascii(rel or '.')}: {e.strerror}")
        folded: set[str] = set()
        for name in names:
            if skip_git and not rel and name == ".git":
                continue
            r = f"{rel}/{name}" if rel else name
            if not NAME_RE.fullmatch(name) or name.endswith(".") or name.lower() == ".git":
                raise ManifestError(f"name not allowed (portable ASCII only): {ascii(r)}")
            if name.lower() in folded:
                raise ManifestError(f"names differ only in case: {ascii(r)}")
            folded.add(name.lower())
            full = os.path.join(dirpath, name)
            st = os.lstat(full)
            if stat.S_ISLNK(st.st_mode):
                raise ManifestError(f"symlink not allowed in a release: {ascii(r)}")
            if st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
                raise ManifestError(f"setuid, setgid or sticky bit: {ascii(r)}")
            if stat.S_ISDIR(st.st_mode):
                visit(full, r, depth + 1)
            elif stat.S_ISREG(st.st_mode):
                fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                        raise ManifestError(f"{ascii(r)}: changed while reading")
                    if fst.st_nlink != 1:
                        raise ManifestError(f"hardlinked file not allowed: {ascii(r)}")
                    digest = _sha256_fd(fd)
                finally:
                    os.close(fd)
                out[r] = f"f:{1 if fst.st_mode & stat.S_IXUSR else 0}:{digest}"
            else:
                raise ManifestError(f"{ascii(r)}: not a file or folder")
            if len(out) > MAX_FILES:
                raise ManifestError("too many files")

    visit(root, "", 0)
    return out


def build(repo: str, release: str, commit: str, lock_sha256: str) -> dict:
    if not RELEASE_RE.fullmatch(release) or not COMMIT_RE.fullmatch(commit):
        raise ManifestError("bad release or commit")
    return {"version": VERSION, "release": release, "commit": commit, "lock_sha256": lock_sha256,
            "files": walk(repo)}


def dumps(doc: dict) -> bytes:
    return (json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def check_shape(doc) -> None:
    """Structure of a parsed manifest (verify.py, before the signature is trusted for anything)."""
    if not (isinstance(doc, dict) and set(doc) == {"version", "release", "commit", "lock_sha256", "files"}):
        raise ManifestError("manifest has unexpected fields")
    if type(doc["version"]) is not int or doc["version"] != VERSION:
        raise ManifestError("unsupported manifest version")
    if not (isinstance(doc["release"], str) and RELEASE_RE.fullmatch(doc["release"])):
        raise ManifestError("manifest release is invalid")
    if not (isinstance(doc["commit"], str) and COMMIT_RE.fullmatch(doc["commit"])):
        raise ManifestError("manifest commit is invalid")
    if not (isinstance(doc["lock_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", doc["lock_sha256"])):
        raise ManifestError("manifest lock_sha256 is invalid")
    files = doc["files"]
    if not (isinstance(files, dict) and 0 < len(files) <= MAX_FILES):
        raise ManifestError("manifest files are invalid")
    for k, v in files.items():
        if not (isinstance(v, str) and re.fullmatch(r"f:[01]:[0-9a-f]{64}", v)):
            raise ManifestError("manifest entry is invalid")
        parts = k.split("/")
        if not all(NAME_RE.fullmatch(p) and not p.endswith(".") and p.lower() != ".git" for p in parts):
            raise ManifestError("manifest path is invalid")
    lock = files.get("library.lock")
    if not (isinstance(lock, str) and lock.endswith(":" + doc["lock_sha256"])):
        raise ManifestError("manifest does not list library.lock with its sha256")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--release", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    try:
        with open(os.path.join(a.repo, "library.lock"), "rb") as f:
            lock_sha = hashlib.sha256(f.read()).hexdigest()
        doc = build(a.repo, a.release, a.commit, lock_sha)
    except (OSError, ManifestError) as e:
        print(f"release-manifest: {e}", file=sys.stderr)
        return 1
    with open(a.out, "wb") as f:
        f.write(dumps(doc))
    print(f"release-manifest: {len(doc['files'])} files")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
