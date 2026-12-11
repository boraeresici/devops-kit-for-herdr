---
name: incident
description: Structured read-only incident triage, timeline capture, and escalation checklist.
allowed-tools: Read, Grep, Glob
---
<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Incident Triage Runbook (Read-Only)

Guide structured incident response without taking unapproved write actions in production.

## Security Boundary
- Read-only triage only. Any production mitigation (restart, rollback, firewall change) must be
  executed by the human operator using the hardware-backed write identity (`ed25519-sk`, D1).
- Never include tokens, private keys, public IPs, or PII in incident summaries.

## Triage Flow
1. **Assess blast radius:** inspect `~/.config/hdk/state/vps-sec.json`, `servers.json`, `github-actions.json`, and `sentry.json`. Note whether any source is `stale` or `unreachable` (stale does not mean healthy).
2. **Classify severity:**
   - **SEV-1:** production outage or security boundary breach (`public_ports > 0`, `ufw_and_docker_user` degraded, `root_public_login: true`).
   - **SEV-2:** elevated error rate, single degraded service, or DMS heartbeat warning.
   - **SEV-3:** staging issue or non-urgent warning.
3. **Propose containment options** with explicit trade-offs (e.g. human-approved rollback via `rollback` runbook, or lockout recovery via provider 2FA VNC console).
4. **Draft timeline:** UTC timestamps, observed signals, actions taken by the operator, and follow-up items.
