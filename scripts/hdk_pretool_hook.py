#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Claude Code PreToolUse guardrail hook for hdk (S4.3).

Reads a Claude Code PreToolUse JSON payload from stdin:
    {"tool_name": "Bash", "tool_input": {"command": "..."}}

Exits 0 to allow; prints a JSON block reason and exits 2 to deny.
Logs every decision (sanitized, never raw secrets) to ~/.local/state/hdk/agent-actions.jsonl.

IMPORTANT LIMITATION (THREAT_MODEL §3.5, S4.3):
Pattern-based hooks and deny lists are defense-in-depth and CAN BE BYPASSED by obfuscation,
encoding, or alternate tools. The real security boundary for production is server-side:
- Read-only SSH user (`hdk-ro` / `sec-auditor`) with forced commands and no write sudo.
- Hardware-key (`ed25519-sk`, touch + verify-required) write identity (`hdk-rw` / `ops-agent`)
  that an agent cannot invoke without physical human touch (DECISIONS D1).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
import action_log  # noqa: E402

# Destructive or high-risk Bash patterns (defense-in-depth).
BLOCKED_BASH: list[tuple[str, re.Pattern]] = [
    ("destructive_rm", re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r")),
    ("disk_wipe", re.compile(r"(?i)\b(mkfs(\.[a-z0-9]+)?|wipefs|dd\s+if=)\b")),
    # Command position only (start, after ; & | or sudo/exec): `grep reboot log` is not a reboot.
    ("system_power", re.compile(
        r"(?i)(?:^|[;&|(]|\bsudo\b(?:\s+-\S+)*|\bexec\b|\bsystemctl\b)\s*(shutdown|reboot|poweroff|halt)\b")),
    ("sql_destructive", re.compile(r"(?i)\b(drop\s+(table|database|schema)|truncate\s+table)\b")),
    ("git_force_push", re.compile(r"(?i)\bgit\s+push\b.*(\s--force\b|\s-f\b|\s--force-with-lease\b)")),
    ("infra_destroy", re.compile(r"(?i)\b(terraform|tofu)\s+destroy\b|\bkubectl\s+delete\b|\bhelm\s+uninstall\b")),
    ("docker_prune_all", re.compile(r"(?i)\bdocker\s+system\s+prune\b.*(-a|--all)")),
    ("firewall_disable", re.compile(r"(?i)\bufw\s+disable\b|\biptables\s+-F\b")),
    ("keychain_read", re.compile(r"(?i)\bsecurity\s+find-(generic|internet)-password\b|\bsecret-tool\s+lookup\b")),
    ("proc_environ", re.compile(r"(?i)/proc/[0-9]+/environ|\bps\s+[a-z]*e[a-z]*w")),
    # Write / admin identities (D1). ops-admin = herdr-vps-stack break-glass root path (V3); it also
    # covers `ansible-playbook -u ops-admin` and `-e ansible_user=ops-admin`.
    ("ssh_write_identity", re.compile(
        r"(?i)\b(ssh|scp|sftp|rsync)\b.*\b(hdk-rw|ops-agent|ops-admin)@"
        r"|\bansible(-playbook)?\b.*(\s-u\s*|--user[=\s]|ansible_user=)(ops-admin|ops-agent|root)\b")),
    ("secret_file_read", re.compile(r"(?i)(~/.ssh/id_|/\.ssh/id_|~/.config/sops|/\.config/sops|secrets\.enc\.yaml|AGE-SECRET-KEY)")),
]

# Paths that agents must not read or modify via Read/Edit/Write tools.
PROTECTED_READ_FRAGMENTS = (
    "/.ssh/id_",
    "/.config/sops/",
    "/secrets/secrets.enc.yaml",
    "/.local/state/hdk/secrets-meta.json",
)

PROTECTED_WRITE_FRAGMENTS = (
    "/.config/hdk/",
    "/.local/state/hdk/",
    "/.claude/settings",
    "/hdk_devops/",
    "/.ssh/",
    "/.config/sops/",
)


def _norm_path(raw: str) -> str:
    p = os.path.expanduser(str(raw or ""))
    return os.path.abspath(p).replace("\\", "/") if p else ""


def evaluate(payload: dict) -> tuple[bool, str, str]:
    """Return (allowed, reason, summary)."""
    tool = str(payload.get("tool_name") or "")
    inp = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}

    if tool == "Bash":
        cmd = str(inp.get("command") or "")
        for name, rx in BLOCKED_BASH:
            if rx.search(cmd):
                return False, f"blocked by hdk guardrail ({name})", cmd
        return True, "", cmd

    if tool in ("Read", "View"):
        path = _norm_path(inp.get("file_path") or inp.get("path") or "")
        base = os.path.basename(path)
        if base == ".env" or base.startswith(".env.") and not base.endswith(".example"):
            return False, "blocked by hdk guardrail (env_file_read)", path
        for frag in PROTECTED_READ_FRAGMENTS:
            if frag in path:
                return False, f"blocked by hdk guardrail (protected_read:{frag.strip('/')})", path
        return True, "", path

    if tool in ("Edit", "Write", "MultiEdit", "NotebookEdit"):
        path = _norm_path(inp.get("file_path") or inp.get("path") or "")
        for frag in PROTECTED_WRITE_FRAGMENTS:
            if frag in path:
                return False, f"blocked by hdk guardrail (protected_write:{frag.strip('/')})", path
        return True, "", path

    return True, "", tool


def main(argv: list[str] | None = None, *, stdin=None, state_dir: str | None = None) -> int:
    stream = stdin if stdin is not None else sys.stdin
    sdir = state_dir or os.environ.get("HDK_STATE_DIR") or action_log.default_state_dir()
    raw = stream.read(1024 * 1024)
    try:
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            raise ValueError
    except ValueError:
        # Fail closed on malformed hook input.
        print(json.dumps({"decision": "block", "reason": "hdk guardrail: invalid hook JSON"}))
        print("hdk guardrail: invalid hook JSON", file=sys.stderr)
        return 2

    tool = str(payload.get("tool_name") or "unknown")
    allowed, reason, summary = evaluate(payload)
    try:
        action_log.append_event(sdir, tool=tool, decision="allow" if allowed else "block",
                                reason=reason, summary=summary)
    except OSError:
        pass  # logging failure must not silently allow a blocked action

    if not allowed:
        print(json.dumps({"decision": "block", "reason": reason}))
        # Claude Code reads the reason for an exit-2 block from stderr; stdout JSON is ignored there.
        print(reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
