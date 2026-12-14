<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Secrets, Guardrails, and SSH Identities (S4)

This document summarises the Phase 2 (S4) controls implemented in `herdr-ops` and their security
boundaries (see `planning/THREAT_MODEL.md` and `planning/DECISIONS.md` D1, D7).

## 1. Secrets (`scripts/secrets`)

- Tokens live in the OS keychain (`security` on macOS, `secret-tool` on Linux), never in config files
  or command-line arguments.
- Every secret is bound to `(source, host, name)` so modifying `inventory.yaml` cannot redirect a
  token to another host.
- MVP enforces **read-only scope (`ro`)** and a **90-day maximum lifetime** (D7), tracked in
  `~/.local/state/hdk/secrets-meta.json` (`0600`, metadata only — no secret values).

```sh
sh scripts/secrets set --source github --host api.github.com --name token --expires-days 90
sh scripts/secrets list
sh scripts/secrets exec --source github --host api.github.com --env GITHUB_TOKEN=token -- <cmd>
```

**Limitation:** On a single-user machine, another process running as the same OS user can also query
the unlocked keychain. The primary boundary is token scope (read-only, single-source, short-lived).

## 2. Inventory & Setup (`scripts/setup.sh`)

```sh
sh scripts/setup.sh --profiles core --backend keychain
```

- Creates `~/.config/hdk/` (`0700`), `~/.config/hdk/state/` (`0700`), and `~/.local/state/hdk/` (`0700`).
- Copies `templates/inventory.example.yaml` to `~/.config/hdk/inventory.yaml` (`0600`) and refuses
  obvious plaintext secret patterns.
- Records the approved SHA-256 of `inventory.yaml` in `~/.local/state/hdk/approved-hosts.json` (`0600`).

## 3. Claude Code Deny Rules & PreToolUse Hook (S4.3)

Merge `templates/claude-settings.hdk.json` into `~/.claude/settings.json` (replacing `<HDK_REPO>` with
your verified clone path).

**Limitation:** String/regex deny rules and `PreToolUse` hooks are **defense-in-depth** and can be
bypassed by obfuscation or alternate tools. They are never the sole protection for production.

## 4. Two-Identity SSH Model (S4.4, D1)

The real production boundary lives **on the server**:
- **Read-only (`hdk-ro` / `sec-auditor` in `herdr-vps-stack`):** `restrict,command=` forced command
  (`templates/ssh/hdk-ro-collector.sh`), zero write sudo, never in the `docker` group.
- **Write (`hdk-rw` / `ops-agent` in `herdr-vps-stack`):** separate `ed25519-sk` hardware key
  (`touch` + `verify-required`), never loaded into `ssh-agent` (`AddKeysToAgent no`).
- **Break-glass admin (optional, e.g. `ops-admin`):** the only root path for configuration
  management. Hardware key with `verify-required` in `authorized_keys`, sudo **with a password**
  (no `NOPASSWD`, `timestamp_timeout=0`), and SSH accepted only from the operator's VPN address.
  The sudo password matters even with a hardware key: SSH connection sharing (`ControlPersist`)
  lets any local process reuse an open, already-touched connection for a while.

## 5. Agent Action Log (S4.5)

`scripts/hdk_pretool_hook.py` logs every allow/block decision (with secrets scrubbed) to
`~/.local/state/hdk/agent-actions.jsonl` (`0600`, rotated at 10 MiB).

**Limitation:** Because the local log is owned by the same OS user, it is for local visibility only.
Authoritative production audit logs must live server-side (`auditd`, `sudo` log, and remote
append-only audit ledger such as Observer VPS).
