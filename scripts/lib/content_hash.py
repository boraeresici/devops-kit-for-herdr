# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Canonical content hash for a skill directory: hdk-tree-v1.

Specification: docs/en/content-hash.md. Summary:
  * The tree is walked through directory file descriptors (openat-style), never by
    re-resolving string paths, so a directory or file swapped for a symlink during
    the walk is detected instead of followed.
  * Every entry must be a regular file or a directory. Symlinks (including the root),
    devices, FIFOs and sockets are an error.
  * Names are restricted to portable ASCII: ^[A-Za-z0-9_.][A-Za-z0-9_.@+-]*$, no trailing
    '.', no Windows-reserved base names, no '.git' (any case). Hidden files are allowed. Paths must not collide
    case-insensitively (ASCII lower-case), directories included.
  * Each file contributes one line:  "F\\0<mode>\\0<path>\\0<sha256 hex>\\n"
    <mode> is "x" if any execute bit is set, else "-". Lines sorted by path bytes.
  * digest = sha256("hdk-tree-v1\\n" + lines); result "sha256-tree-v1:<hex>".
  * A tree with no files is an error. Limits are enforced (see constants).

Standard library only. POSIX only (Linux, macOS).
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import sys

PREFIX = "sha256-tree-v1:"
HEADER = b"hdk-tree-v1\n"

MAX_FILES = 5000
MAX_DIRS = 1000
MAX_DEPTH = 32
MAX_FILE_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 100 * 1024 * 1024
MAX_NAME_LEN = 255
MAX_PATH_LEN = 1024
_CHUNK = 1024 * 1024

_NAME_RE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.@+-]*")
_WINDOWS_RESERVED = {"con", "prn", "aux", "nul"} | {f"com{i}" for i in range(1, 10)} | {f"lpt{i}" for i in range(1, 10)}

_DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
_FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)


class ContentHashError(Exception):
    """The tree cannot be hashed canonically (and must not be trusted)."""


def check_name(name: str) -> None:
    if len(name) > MAX_NAME_LEN:
        raise ContentHashError(f"name too long: {name[:40]!r}...")
    if not _NAME_RE.fullmatch(name):
        raise ContentHashError(f"name not allowed (portable ASCII only): {name!r}")
    if name.endswith("."):
        raise ContentHashError(f"name must not end with '.': {name!r}")
    lower = name.lower()
    if name in (".", "..") or lower == ".git":
        raise ContentHashError(f"name not allowed: {name!r}")
    if lower.split(".", 1)[0] in _WINDOWS_RESERVED:
        raise ContentHashError(f"Windows-reserved name: {name!r}")


def _same(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _hash_file(parent_fd: int, name: str, rel: str, expected: os.stat_result) -> tuple[str, str, int]:
    fd = os.open(name, _FILE_FLAGS, dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not _same(before, expected):
            raise ContentHashError(f"file changed during hashing: {rel}")
        if before.st_size > MAX_FILE_BYTES:
            raise ContentHashError(f"file larger than {MAX_FILE_BYTES} bytes: {rel}")
        h = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, _CHUNK)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_FILE_BYTES:
                raise ContentHashError(f"file larger than {MAX_FILE_BYTES} bytes: {rel}")
            h.update(chunk)
        after = os.fstat(fd)
        if (after.st_size, after.st_mtime_ns) != (before.st_size, before.st_mtime_ns) or total != before.st_size:
            raise ContentHashError(f"file changed during hashing: {rel}")
    finally:
        os.close(fd)
    exe = "x" if after.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) else "-"
    return exe, h.hexdigest(), total


def tree_entries(root: str) -> list[tuple[str, str, str]]:
    """Return sorted (path, mode, sha256) for every file under root."""
    try:
        root_fd = os.open(root, _DIR_FLAGS)
    except OSError as exc:
        raise ContentHashError(f"cannot open root as a directory without following symlinks: {exc}") from exc

    entries: list[tuple[str, str, str]] = []
    seen: dict[str, str] = {}
    dirs = 0
    total_bytes = 0
    # Each stack frame: (dir fd, relative path, depth, iterator over sorted names)
    stack: list[tuple[int, str, int, object]] = []
    try:
        stack.append((root_fd, "", 0, iter(sorted(os.listdir(root_fd)))))
        while stack:
            dfd, drel, depth, names = stack[-1]
            name = next(names, None)  # type: ignore[call-overload]
            if name is None:
                os.close(dfd)
                stack.pop()
                continue
            check_name(name)
            rel = f"{drel}/{name}" if drel else name
            if len(rel) > MAX_PATH_LEN:
                raise ContentHashError(f"path too long: {rel[:60]}...")
            key = rel.lower()
            if key in seen:
                raise ContentHashError(f"case-insensitive path collision: {seen[key]!r} vs {rel!r}")
            seen[key] = rel
            st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                raise ContentHashError(f"symlink not allowed: {rel}")
            if stat.S_ISDIR(mode):
                dirs += 1
                if dirs > MAX_DIRS:
                    raise ContentHashError(f"more than {MAX_DIRS} directories")
                if depth + 1 > MAX_DEPTH:
                    raise ContentHashError(f"deeper than {MAX_DEPTH} levels: {rel}")
                try:
                    cfd = os.open(name, _DIR_FLAGS, dir_fd=dfd)
                except OSError as exc:
                    raise ContentHashError(f"directory changed during hashing: {rel} ({exc})") from exc
                if not _same(os.fstat(cfd), st):
                    os.close(cfd)
                    raise ContentHashError(f"directory changed during hashing: {rel}")
                stack.append((cfd, rel, depth + 1, iter(sorted(os.listdir(cfd)))))
                continue
            if not stat.S_ISREG(mode):
                raise ContentHashError(f"not a regular file: {rel}")
            if len(entries) >= MAX_FILES:
                raise ContentHashError(f"more than {MAX_FILES} files")
            try:
                exe, digest, size = _hash_file(dfd, name, rel, st)
            except OSError as exc:
                raise ContentHashError(f"cannot read {rel}: {exc}") from exc
            total_bytes += size
            if total_bytes > MAX_TOTAL_BYTES:
                raise ContentHashError(f"tree larger than {MAX_TOTAL_BYTES} bytes")
            entries.append((rel, exe, digest))
    finally:
        for dfd, *_ in stack:
            try:
                os.close(dfd)
            except OSError:
                pass

    if not entries:
        raise ContentHashError("tree contains no files")
    entries.sort(key=lambda e: e[0].encode("ascii"))
    return entries


def tree_hash(root: str) -> str:
    """Canonical hdk-tree-v1 hash of a skill directory."""
    h = hashlib.sha256(HEADER)
    for rel, exe, digest in tree_entries(root):
        h.update(b"F\0" + exe.encode() + b"\0" + rel.encode("ascii") + b"\0" + digest.encode() + b"\n")
    return PREFIX + h.hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: content_hash.py <skill-directory>", file=sys.stderr)
        return 2
    try:
        print(tree_hash(argv[1]))
    except (ContentHashError, OSError) as exc:
        msg = "".join(c if c.isprintable() else "?" for c in str(exc))
        print(f"error: {msg}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
