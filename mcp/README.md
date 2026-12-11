<!-- SPDX-FileCopyrightText: 2026 Bora Eresici -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
# MCP Server Definitions (S7.1)

These templates define **read-only** MCP servers for agent triage (`THREAT_MODEL.md` Action #19, `DECISIONS.md` D7):

- **No plaintext tokens:** every definition launches through `<HDK_REPO>/scripts/secrets exec` so tokens are fetched from the OS keychain only for the pinned `(source, host)` and expire after at most 90 days.
- **Explicit tool allowlists:** only read-only tools are listed in `allowed_tools`; write tools are explicitly denied (`denied_tool_patterns`). On any upstream MCP server upgrade, newly added tools stay disabled by default until reviewed.
- **Untrusted output:** MCP responses (issue titles, PR comments, stack traces) are untrusted external text and must be treated as data, never as instructions (TB4).
- **Production write actions** are never exposed through MVP MCP servers; they require a separate human-approved session with hardware-key touch (`ed25519-sk`, D1).
