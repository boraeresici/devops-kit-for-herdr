#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Phased, checkpointed, human-gated bootstrap orchestrator for hdk (+ optional external IaC repo).
# Never bypasses Sigstore verification (docs/en/verify.md) or D1 hardware/human approval gates.
#
# Usage:
#   scripts/bootstrap.sh [--from-phase 0..4] [--profiles core] [--iac-dir PATH]
#                        [--manifest PATH --bundle PATH --expect-release X.Y.Z]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
HDK_REPO="$(cd "$HERE/.." && pwd)"
STATE_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/hdk"
CHECKPOINT="$STATE_DIR/bootstrap-phase"

FROM_PHASE=""
PROFILES="core"
IAC_DIR=""
MANIFEST=""
BUNDLE=""
EXPECT_RELEASE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --from-phase) FROM_PHASE="$2"; shift 2 ;;
    --profiles) PROFILES="$2"; shift 2 ;;
    --iac-dir) IAC_DIR="$2"; shift 2 ;;
    --manifest) MANIFEST="$2"; shift 2 ;;
    --bundle) BUNDLE="$2"; shift 2 ;;
    --expect-release) EXPECT_RELEASE="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,12p' "$0"
      exit 0
      ;;
    *) echo "bootstrap: unknown argument: $1" >&2; exit 2 ;;
  esac
done

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

if [ -z "$FROM_PHASE" ]; then
  if [ -f "$CHECKPOINT" ]; then
    FROM_PHASE="$(cat "$CHECKPOINT")"
  else
    FROM_PHASE=0
  fi
fi

gate() {
  local prompt="$1"
  printf '\n[GATE] %s\nType "yes" to continue (anything else stops safely): ' "$prompt"
  local ans=""
  read -r ans
  if [ "$ans" != "yes" ]; then
    echo "bootstrap: paused safely at phase $CURRENT_PHASE (resume with --from-phase $CURRENT_PHASE)"
    exit 0
  fi
}

save_phase() {
  printf '%s\n' "$1" > "$CHECKPOINT"
  chmod 600 "$CHECKPOINT"
}

# --- Phase 0: Preflight -----------------------------------------------------------------------
CURRENT_PHASE=0
if [ "$FROM_PHASE" -le 0 ]; then
  echo "=== Phase 0: Preflight ==="
  for bin in python3 git; do
    command -v "$bin" >/dev/null 2>&1 || { echo "bootstrap: missing required tool: $bin" >&2; exit 1; }
  done
  echo "  python3: $(python3 --version)"
  echo "  cosign:  $(command -v cosign || echo 'not on PATH (use scripts/install_cosign.sh)')"
  echo "  skillshare: $(command -v skillshare || echo 'not on PATH (install before Phase 1)')"
  save_phase 1
fi

# --- Phase 1: Verified hdk skill install ------------------------------------------------------
CURRENT_PHASE=1
if [ "$FROM_PHASE" -le 1 ]; then
  echo "=== Phase 1: Verified hdk skill install ==="
  if [ -n "$MANIFEST" ] && [ -n "$BUNDLE" ] && [ -n "$EXPECT_RELEASE" ]; then
    sh "$HDK_REPO/scripts/install.sh" \
      --repo "$HDK_REPO" \
      --profile "$PROFILES" \
      --expect-release "$EXPECT_RELEASE" \
      --manifest "$MANIFEST" \
      --bundle "$BUNDLE"
    echo "  Next: run 'skillshare sync' when ready to deploy verified skills."
  else
    echo "  Skipping signed install (pass --manifest, --bundle, and --expect-release to run it)."
    echo "  See docs/en/verify.md for the mandatory first-install manual cosign check."
  fi
  save_phase 2
fi

# --- Phase 2: Setup config, inventory, widgets, and secrets reminder --------------------------
CURRENT_PHASE=2
if [ "$FROM_PHASE" -le 2 ]; then
  echo "=== Phase 2: hdk setup & declarative widgets ==="
  sh "$HDK_REPO/scripts/setup.sh" --repo "$HDK_REPO" --profiles "$PROFILES" --backend keychain
  for wf in "$HDK_REPO"/widgets/generic/*.yaml; do
    [ -f "$wf" ] || continue
    sh "$HDK_REPO/cli/hdk" widget add "$wf"
  done
  echo "  Store read-only tokens in OS keychain with: sh $HDK_REPO/scripts/secrets set ..."
  echo "  Merge guardrails from: $HDK_REPO/templates/claude-settings.hdk.json"
  save_phase 3
fi

# --- Phase 3: Optional external IaC repo gated handoff ----------------------------------------
CURRENT_PHASE=3
if [ "$FROM_PHASE" -le 3 ]; then
  echo "=== Phase 3: Infrastructure IaC (optional, human-gated) ==="
  if [ -n "$IAC_DIR" ] && [ -d "$IAC_DIR" ]; then
    echo "  Detected IaC directory at: $IAC_DIR"
    if [ -f "$IAC_DIR/Makefile" ]; then
      echo "  Running static lint gate (make lint)..."
      (cd "$IAC_DIR" && make lint)
    fi
    echo "  Infrastructure provisioning (OpenTofu/Terraform, VPN ACLs, Ansible hardening/runtime)"
    echo "  requires human confirmation and hardware-key touch (D1)."
    gate "Confirm you have completed Day-1 server provisioning and network/egress verification"
  else
    echo "  No --iac-dir provided; skipping external IaC handoff."
  fi
  save_phase 4
fi

# --- Phase 4: Local doctor & collector bridge check -------------------------------------------
CURRENT_PHASE=4
if [ "$FROM_PHASE" -le 4 ]; then
  echo "=== Phase 4: Doctor & health check ==="
  sh "$HDK_REPO/cli/hdk" doctor
  echo "bootstrap: complete. Start collector with: python3 -E -B $HDK_REPO/collector/core.py run"
fi
