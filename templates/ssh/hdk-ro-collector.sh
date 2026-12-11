#!/bin/sh
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
#
# Forced-command wrapper for the read-only hdk collector SSH key (S4.4, THREAT_MODEL TB1 #13).
# Install on target server at /usr/local/lib/hdk/hdk-ro-collector.sh (root:root, 0755) and bind in
# ~hdk-ro/.ssh/authorized_keys:
#   restrict,command="/usr/local/lib/hdk/hdk-ro-collector.sh" ssh-ed25519 AAAA... hdk-collector
#
# Never add hdk-ro to the `docker` group (root-equivalent). Use a narrow sudoers rule or a
# read-only docker-socket-proxy if container status is needed.
set -eu
PATH=/usr/sbin:/sbin:/usr/bin:/bin

case "${SSH_ORIGINAL_COMMAND:-}" in
  df)
    exec df -P -B1
    ;;
  free)
    exec free -b
    ;;
  uptime)
    exec uptime -p
    ;;
  systemctl-failed)
    exec systemctl list-units --failed --no-legend --no-pager
    ;;
  vps-sec-state)
    # Read-only bridge to herdr-vps-stack vps-sec (CONTRACTS.md §2).
    exec cat /var/lib/vps-sec/state.json
    ;;
  *)
    echo "hdk-ro-collector: command not allowed" >&2
    exit 126
    ;;
esac
