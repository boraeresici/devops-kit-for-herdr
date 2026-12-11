#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Read-only collector source for herdr-vps-stack `vps-sec` state JSON (S5.3 / CONTRACTS.md §2).

Fetches `/var/lib/vps-sec/state.json` from each configured VPS via read-only SSH
(`sec-auditor` / `hdk-ro`, BatchMode=yes, ForwardAgent=no, StrictHostKeyChecking=yes) and
converts checks + alerts into hdk state.schema.json v1 (`vps-sec.json`).

Staleness contract: if `now - generated_at > ttl_seconds`, status is downgraded to `warn`
with an explicit stale message — never reported as `ok`.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import subprocess
import sys

from collector import core

SSH_HOST_RE = core.re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def parse_vps_sec(node_fallback: str, env_name: str, payload: dict, *, now: dt.datetime | None = None) -> tuple[str, list[dict]]:
    """Convert one vps-sec state JSON payload into (node_status, items)."""
    node = str(payload.get("node") or node_fallback)
    gen_raw = str(payload.get("generated_at") or "")
    ttl = int(payload.get("ttl_seconds") or 600)
    stale = False
    try:
        gen = dt.datetime.fromisoformat(gen_raw.replace("Z", "+00:00"))
        age = (core.now_utc(now) - gen.astimezone(dt.timezone.utc)).total_seconds()
        if age > ttl or age < -120:
            stale = True
    except ValueError:
        stale = True

    overall = str(payload.get("overall_status") or "unknown")
    status_map = {"ok": "ok", "warn": "warn", "warning": "warn", "error": "error", "critical": "error"}
    node_status = status_map.get(overall, "unknown")
    if stale and node_status == "ok":
        node_status = "warn"

    items: list[dict] = []
    checks = payload.get("checks") if isinstance(payload.get("checks"), dict) else {}

    def add_check(key: str, label: str, val: str, cstatus: str) -> None:
        st = status_map.get(cstatus, "unknown")
        if stale and st == "ok":
            st = "warn"
        items.append({
            "id": f"{node}:{key}",
            "title": f"{node} · {label}" + (" (stale)" if stale else ""),
            "status": st,
            "env": env_name,
            "value": val,
        })

    ports = checks.get("public_ports")
    if isinstance(ports, dict):
        unexp = int(ports.get("unexpected_listeners", 0))
        add_check("ports", "Public ports", f"{unexp} unexpected", str(ports.get("status", "unknown")))

    ufw = checks.get("ufw_and_docker_user")
    if isinstance(ufw, dict):
        val = "active+guarded" if (ufw.get("ufw_active") and ufw.get("docker_user_guarded")) else "degraded"
        add_check("firewall", "UFW & DOCKER-USER", val, str(ufw.get("status", "unknown")))

    ssh = checks.get("ssh_hardening")
    if isinstance(ssh, dict):
        val = "root-blocked" if not ssh.get("root_public_login") else "ROOT-OPEN"
        add_check("ssh", "SSH hardening", val, str(ssh.get("status", "unknown")))

    upd = checks.get("os_security_updates")
    if isinstance(upd, dict):
        pend = int(upd.get("pending_security_packages", 0))
        add_check("updates", "OS security updates", f"{pend} pending", str(upd.get("status", "unknown")))

    dms = checks.get("dms_heartbeat")
    if isinstance(dms, dict):
        add_check("dms", "DMS heartbeat", str(dms.get("status", "unknown")), str(dms.get("status", "unknown")))

    for idx, alert in enumerate(payload.get("alerts") or []):
        msg = alert.get("message") if isinstance(alert, dict) else str(alert)
        items.append({
            "id": f"{node}:alert-{idx}",
            "title": f"{node} · alert: {msg}",
            "status": "error",
            "env": env_name,
        })

    if not items:
        items.append({"id": f"{node}:summary", "title": f"{node} · vps-sec", "status": node_status, "env": env_name})
    return node_status, items


def fetch_node(ssh_host: str, *, timeout: int = 15) -> dict:
    if not SSH_HOST_RE.fullmatch(ssh_host):
        raise core.CollectorError(f"invalid ssh_host: {ssh_host!r}")
    cmd = [
        "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ForwardAgent=no", "-o", f"ConnectTimeout={timeout}",
        "--", ssh_host, "vps-sec-state",
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    except (OSError, subprocess.SubprocessError) as e:
        raise core.UnreachableError(f"ssh to {ssh_host} failed: {type(e).__name__}")
    if r.returncode != 0:
        raise core.UnreachableError(f"ssh to {ssh_host} exited {r.returncode}")
    try:
        doc = json.loads(r.stdout)
        if not isinstance(doc, dict):
            raise ValueError
        return doc
    except ValueError:
        raise core.CollectorError(f"invalid vps-sec JSON from {ssh_host}")


def collect(inventory: dict, *, fetcher=fetch_node, now: dt.datetime | None = None) -> dict:
    items: list[dict] = []
    worst = "ok"
    rank = {"ok": 0, "warn": 1, "error": 2, "unreachable": 2, "unknown": 1}
    envs = inventory.get("environments") if isinstance(inventory.get("environments"), list) else []
    checked = 0
    for env in envs:
        ename = str(env.get("name") or "default")
        for srv in env.get("servers") or []:
            ssh_host = str(srv.get("ssh_host") or "")
            name = str(srv.get("name") or ssh_host)
            if not ssh_host:
                continue
            checked += 1
            try:
                raw = fetcher(ssh_host)
                st, node_items = parse_vps_sec(name, ename, raw, now=now)
                items.extend(node_items)
                if rank.get(st, 1) > rank.get(worst, 0):
                    worst = st
            except core.CollectorError as e:
                worst = "error" if worst != "unreachable" else worst
                items.append({"id": f"{name}:error", "title": f"{name} · {e}", "status": "error", "env": ename})
    if checked == 0:
        return core.build_state("vps-sec", "unknown", [], message="No servers configured in inventory.yaml", now=now)
    return core.build_state("vps-sec", worst, items, stale_after_seconds=600, now=now)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Collect vps-sec state from servers (S5.3).")
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--app-state-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    inv = core.check_inventory_approval(a.config_dir, a.app_state_dir)
    doc = collect(inv)
    core.write_state(a.out_dir, doc)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
