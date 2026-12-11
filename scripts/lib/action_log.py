# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Local agent action log (S4.5).

Appends structured JSONL records to ~/.local/state/hdk/agent-actions.jsonl (mode 0600).
Automatically redacts common token patterns and caps line length so secrets/raw dumps never
enter the log.

Limitation (THREAT_MODEL #18): a local log owned by the same OS user is a hygiene/visibility
record, NOT tamper-proof against a compromised agent or mod running as the same user.
Authoritative production audit logs must live server-side (auditd/sudo + remote Observer VPS).
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import stat

LOG_NAME = "agent-actions.jsonl"
MAX_LOG_BYTES = 10 * 1024 * 1024
MAX_SUMMARY_LEN = 240

_SCRUB_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{12,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}"),
    re.compile(r"\bsntry[su]_[A-Za-z0-9_=+-]{12,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{12,}"),
    re.compile(r"(?i)\b(bearer|token|password|secret|api[_-]?key)\s*[:=]\s*[^\s\"']{6,}"),
)


def default_state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "hdk")


def sanitize(text: str, limit: int = MAX_SUMMARY_LEN) -> str:
    s = "".join(c if " " <= c <= "~" else " " for c in str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    for rx in _SCRUB_PATTERNS:
        s = rx.sub("[REDACTED]", s)
    return s[:limit]


def append_event(state_dir: str, *, tool: str, decision: str, reason: str = "", summary: str = "") -> str:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    st = os.lstat(state_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(f"state_dir is not a plain folder: {state_dir}")
    path = os.path.join(state_dir, LOG_NAME)
    if os.path.lexists(path):
        pst = os.lstat(path)
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISREG(pst.st_mode):
            raise OSError(f"action log is not a regular file: {path}")
        if pst.st_size >= MAX_LOG_BYTES:
            os.replace(path, path + ".1")

    record = {
        "ts": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": sanitize(tool, 60),
        "decision": sanitize(decision, 20),
        "reason": sanitize(reason, 160),
        "summary": sanitize(summary, MAX_SUMMARY_LEN),
    }
    line = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    return path
