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


# vps-sec vocabulary (herdr-vps-stack schemas/vps-sec-state.schema.json) -> hdk item status.
# "blocked" is the most severe vps-sec state and must never render as "unknown".
STATUS_MAP = {
    "ok": "ok",
    "warn": "warn", "warning": "warn",
    "blocked": "error", "error": "error", "critical": "error",
    "failed": "warn",      # dms_heartbeat: ping failed (vps-sec raises a warn alert for it)
    "skipped": "unknown",  # dms_heartbeat: no DMS credential configured, or node is blocked
}
ALERT_SEVERITY = {"blocked": "error", "error": "error", "critical": "error", "warn": "warn", "warning": "warn"}
RANK = {"ok": 0, "unknown": 1, "warn": 2, "error": 3}
TTL_MIN, TTL_MAX, TTL_DEFAULT = 60, 3600, 600  # bounds of the vps-sec schema
MAX_SSH_OUTPUT = 256 * 1024


def _as_int(raw, default: int = 0, lo: int = 0, hi: int = 10**9) -> int:
    """Remote values are untrusted: never let a bad number crash the whole source."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        return default
    try:
        return max(lo, min(hi, int(raw)))
    except (ValueError, OverflowError):
        return default


def parse_vps_sec(node_name: str, env_name: str, payload: dict, *, now: dt.datetime | None = None) -> tuple[str, list[dict]]:
    """Convert one vps-sec state JSON payload into (node_status, items).

    `node_name` is the name from the approved local inventory. The remote `node` field is not
    used for ids or titles: a compromised server must not be able to speak for another one.
    """
    node = node_name
    gen_raw = str(payload.get("generated_at") or "")
    ttl = _as_int(payload.get("ttl_seconds"), TTL_DEFAULT, TTL_MIN, TTL_MAX)
    stale = False
    try:
        gen = dt.datetime.fromisoformat(gen_raw.replace("Z", "+00:00"))
        if gen.tzinfo is None:
            gen = gen.replace(tzinfo=dt.timezone.utc)
        age = (core.now_utc(now) - gen.astimezone(dt.timezone.utc)).total_seconds()
        if age > ttl or age < -120:
            stale = True
    except (ValueError, OverflowError):
        stale = True

    node_status = STATUS_MAP.get(str(payload.get("overall_status") or ""), "unknown")
    if stale and node_status == "ok":
        node_status = "warn"

    items: list[dict] = []
    checks = payload.get("checks") if isinstance(payload.get("checks"), dict) else {}

    def bump(st: str) -> None:
        nonlocal node_status
        if RANK.get(st, 1) > RANK.get(node_status, 1):
            node_status = st

    def add_check(key: str, label: str, val: str, cstatus: str, *, counts: bool = True) -> None:
        st = STATUS_MAP.get(cstatus, "unknown")
        if stale and st == "ok":
            st = "warn"
        if counts:
            bump(st)
        items.append({
            "id": f"{node}:{key}",
            "title": f"{node} · {label}" + (" (stale)" if stale else ""),
            "status": st,
            "env": env_name,
            "value": val,
        })

    ports = checks.get("public_ports")
    if isinstance(ports, dict):
        unexp = _as_int(ports.get("unexpected_listeners"))
        add_check("ports", "Public ports", f"{unexp} unexpected", str(ports.get("status", "unknown")))

    ufw = checks.get("ufw_and_docker_user")
    if isinstance(ufw, dict):
        val = "active+guarded" if (ufw.get("ufw_active") is True and ufw.get("docker_user_guarded") is True) else "degraded"
        add_check("firewall", "UFW & DOCKER-USER", val, str(ufw.get("status", "unknown")))

    ssh = checks.get("ssh_hardening")
    if isinstance(ssh, dict):
        val = "root-blocked" if ssh.get("root_public_login") is False else "ROOT-OPEN"
        add_check("ssh", "SSH hardening", val, str(ssh.get("status", "unknown")))

    upd = checks.get("os_security_updates")
    if isinstance(upd, dict):
        pend = _as_int(upd.get("pending_security_packages"))
        add_check("updates", "OS security updates", f"{pend} pending", str(upd.get("status", "unknown")))

    dms = checks.get("dms_heartbeat")
    if isinstance(dms, dict):
        dstatus = str(dms.get("status", "unknown"))
        # "skipped" (no DMS configured) is shown but does not degrade the node on its own.
        add_check("dms", "DMS heartbeat", dstatus, dstatus, counts=dstatus != "skipped")

    alerts = payload.get("alerts") if isinstance(payload.get("alerts"), list) else []
    for idx, alert in enumerate(alerts[:50]):
        if isinstance(alert, dict):
            # vps-sec contract field is `summary`; `message` kept as a fallback.
            msg = str(alert.get("summary") or alert.get("message") or alert.get("code") or "alert")
            code = str(alert.get("code") or "")
            st = ALERT_SEVERITY.get(str(alert.get("severity") or ""), "error")
        else:
            msg, code, st = str(alert), "", "error"
        bump(st)
        items.append({
            "id": f"{node}:alert-{idx}",
            "title": f"{node} · alert: {msg}",
            "status": st,
            "env": env_name,
            **({"value": code} if code else {}),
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
    if len(r.stdout) > MAX_SSH_OUTPUT:
        raise core.CollectorError(f"vps-sec output from {ssh_host} is too large")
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
    envs = inventory.get("environments") if isinstance(inventory.get("environments"), list) else []
    checked = 0
    for env in envs:
        if not isinstance(env, dict):
            continue
        ename = str(env.get("name") or "default")
        servers = env.get("servers") if isinstance(env.get("servers"), list) else []
        for srv in servers:
            if not isinstance(srv, dict):
                continue
            ssh_host = str(srv.get("ssh_host") or "")
            name = str(srv.get("name") or ssh_host)
            if not ssh_host:
                continue
            checked += 1
            try:
                raw = fetcher(ssh_host)
                st, node_items = parse_vps_sec(name, ename, raw, now=now)
            except core.CollectorError as e:
                st, node_items = "error", [{"id": f"{name}:error", "title": f"{name} · {e}", "status": "error", "env": ename}]
            except Exception as e:  # one hostile or broken node must not blank the whole panel
                st, node_items = "error", [{"id": f"{name}:error", "status": "error", "env": ename,
                                            "title": f"{name} · vps-sec payload rejected ({type(e).__name__})"}]
            items.extend(node_items)
            if RANK.get(st, 1) > RANK.get(worst, 0):
                worst = st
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
