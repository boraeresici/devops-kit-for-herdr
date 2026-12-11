---
name: backup-verify
description: Read-only checklist for verifying backup freshness, encryption, and restore-drill readiness.
allowed-tools: Read, Grep, Glob
---
<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Backup Verification (Read-Only)

Audit backup health and restore readiness without modifying backup archives or production data.

## Steps
1. Check local inventory (`~/.config/hdk/inventory.yaml`) and state files for backup-related services and recent run status.
2. Verify against the backup checklist:
   - **Freshness:** latest backup timestamp is within the defined RPO window.
   - **Off-host isolation:** encrypted copies exist outside the primary VPS.
   - **Key availability:** decryption key (`age` / password manager) is verified accessible to the operator (never read the key file itself in the agent session).
   - **Restore drill:** confirm the date of the last successful restore test in staging.
3. Report gaps as actionable items for the operator.
