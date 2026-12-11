<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# Getting Started — DevOps Kit for Herdr (`hdk`)

## 1. Verify and Install Skills
Follow [verify.md](verify.md) to verify the signed release manifest with `cosign`, then install your chosen profile:

```sh
sh scripts/install.sh --profile core --expect-release X.Y.Z \
  --manifest ~/hdk-release/release-manifest.json \
  --bundle ~/hdk-release/release-manifest.sigstore.json
skillshare sync
```

## 2. Initialise Config, Secrets, and Guardrails
```sh
sh scripts/setup.sh --profiles core --backend keychain
# Edit ~/.config/hdk/inventory.yaml (NO SECRETS), then re-run setup.sh to approve host changes.
sh scripts/secrets set --source github --host api.github.com --name token --expires-days 90
sh scripts/secrets set --source sentry --host sentry.io --name token --expires-days 90
```
- Merge `templates/claude-settings.hdk.json` into `~/.claude/settings.json` (see [guardrails.md](guardrails.md)).
- Configure read-only vs hardware-key SSH identities from `templates/ssh/`.

## 3. Register Widgets and Run Collector
```sh
for w in widgets/generic/*.yaml; do sh cli/hdk widget add "$w"; done
sh cli/hdk doctor
python3 -E -B collector/core.py run-once --sources vps_sec,ssh_host,github_actions,sentry
```
Or run the phased interactive orchestrator: `scripts/bootstrap.sh --profiles core`.

## 4. Auditing & Uninstall
- **Audit installed skills against a new signed release (yank/tamper check):**
  `sh scripts/verify.sh --repo hdk --expect-release X.Y.Z --manifest ... --bundle ... --installed --quarantine-yanked`
  (see [yank-and-recovery.md](yank-and-recovery.md)).
- **Uninstall:** remove `hdk_devops/` from your skillshare source and run `skillshare sync`; delete `~/.config/hdk/` and `~/.local/state/hdk/`; remove keychain entries with `sh scripts/secrets delete ...`.

## 5. Threat Model Summary
- **Single-user desktop limit:** OS keychain and state files (`0600`) protect against accidental leaks, not a malicious process running as the same OS user.
- **Real production boundary:** server-side read-only SSH (`hdk-ro` / `sec-auditor` with forced commands) vs hardware-backed `ed25519-sk` write identity (`hdk-rw` / `ops-agent`, touch + `verify-required`).
- **Single maintainer:** scanner, reviewer, and signer are the same person; review what you install.
