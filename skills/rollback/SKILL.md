---
name: rollback
description: Human-approved production rollback runbook (prod_write — requires D1 hardware-key touch).
allowed-tools: Read, Grep, Glob
---
<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Production Rollback Runbook (`prod_write` · D1 Hardware Approval Required)

Prepare and verify a production rollback plan. **The agent never executes the rollback itself**;
the human operator runs the rollback command with physical hardware-key confirmation (`ed25519-sk`).

## Security Boundary (DECISIONS D1 / THREAT_MODEL §3.5)
- Always resolve target host and environment from `~/.config/hdk/inventory.yaml`, never from a state file label alone.
- Confirm the exact target host, application name, current ref, and rollback target ref with the operator before displaying the command.
- Execution must use the operator's hardware-backed write identity (`ops-agent` / `hdk-rw` with `ed25519-sk` touch + `verify-required`).

## Steps
1. **Verify rollback target:** identify the last known-good release tag/commit from CI (`github-actions.json`) or release history.
2. **Pre-flight summary for human confirmation:**
   - Target environment & resolved host
   - Application / service name
   - Current ref -> Target ref
   - Expected impact / downtime (using your operator rollback script)
3. **Operator execution command:** present the exact command for the operator to run in their own terminal (never auto-execute).
4. **Post-rollback verification:** run the `deploy-check` runbook once the operator confirms completion.
