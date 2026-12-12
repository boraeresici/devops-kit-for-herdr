<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# `devops` Herdr Layout (S6.4)

Two-column DevOps Control Console layout for Herdr:

- **Left column (read-only status panels via `hdk-state`):**
  - Top pane: `hdk System` (`hdk-system.json`), `VPS Security` (`vps-sec.json`), `Servers` (`servers.json`).
  - Bottom pane: `GitHub Actions` (`github-actions.json`), `Sentry` (`sentry.json`).
- **Right column (interactive workspace):**
  - `Ops Terminal`: run `cli/hdk`, `scripts/setup.sh`, `scripts/secrets`, Claude Code agent sessions, and human-approved D1 (`ed25519-sk`) commands.

## Security Boundary
- Every left-column panel uses the read-only `hdk-state` mod (`readTextFile` + `watchFolder` only, fixed to `~/.config/hdk/state`, zero `exec`/`fetch`/writes).
- Configuration edits, keychain operations, and production approvals stay in the terminal pane outside widget code (`THREAT_MODEL.md` TB3 / §3.2 / §3.5).

## Usage
1. Copy `herdr/mods/hdk-state` into your Herdr mods directory (e.g. `~/.config/herdr/mods/hdk-state`).
2. Copy `herdr/layouts/devops/layout.json` into your Herdr layouts directory (e.g. `~/.config/herdr/layouts/devops.json`) and switch via Herdr's layout picker (`layout.set`).
3. Start the local collector: `python3 -E -B collector/core.py run`.
