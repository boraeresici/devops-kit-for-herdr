#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Read-only SSH server health collector (S5.3: uptime, df, free, systemctl-failed)."""
from __future__ import annotations

import argparse
import datetime as dt
import subprocess
import sys

from collector import core

SSH_HOST_RE = core.re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _ssh_cmd(ssh_host: str, command: str, timeout: int = 10) -> str:
    if not SSH_HOST_RE.fullmatch(ssh_host):
        raise core.CollectorError(f"invalid ssh_host: {ssh_host!r}")
    try:
        r = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
             "-o", "ForwardAgent=no", "-o", f"ConnectTimeout={timeout}", "--", ssh_host, command],
            capture_output=True, text=True, timeout=timeout + 5,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise core.UnreachableError(f"ssh {ssh_host} {command} failed: {type(e).__name__}")
    if r.returncode != 0:
        raise core.UnreachableError(f"ssh {ssh_host} {command} exited {r.returncode}")
    return r.stdout.strip()


def parse_root_disk_pct(df_out: str) -> int | None:
    for line in df_out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6 and parts[5] == "/":
            try:
                return max(0, min(100, int(parts[4].rstrip("%"))))
            except ValueError:
                return None
    return None


def collect(inventory: dict, *, runner=_ssh_cmd, now: dt.datetime | None = None) -> dict:
    items: list[dict] = []
    worst = "ok"
    envs = inventory.get("environments") if isinstance(inventory.get("environments"), list) else []
    checked = 0
    for env in envs:
        if not isinstance(env, dict):
            continue
        ename = str(env.get("name") or "default")
        for srv in (env.get("servers") if isinstance(env.get("servers"), list) else []):
            if not isinstance(srv, dict):
                continue
            ssh_host = str(srv.get("ssh_host") or "")
            name = str(srv.get("name") or ssh_host)
            if not ssh_host:
                continue
            checked += 1
            try:
                up = runner(ssh_host, "uptime")
                df_out = runner(ssh_host, "df")
                failed_units = [ln for ln in runner(ssh_host, "systemctl-failed").splitlines() if ln.strip()]
                pct = parse_root_disk_pct(df_out)
                disk_st = "error" if (pct is not None and pct >= 90) else "warn" if (pct is not None and pct >= 80) else "ok"
                unit_st = "error" if failed_units else "ok"
                st = "error" if "error" in (disk_st, unit_st) else "warn" if "warn" in (disk_st, unit_st) else "ok"
                if st == "error":
                    worst = "error"
                elif st == "warn" and worst == "ok":
                    worst = "warn"
                items.append({
                    "id": f"{name}:disk",
                    "title": f"{name} · root disk ({up})",
                    "status": disk_st,
                    "env": ename,
                    "value": pct if pct is not None else "n/a",
                    "unit": "%" if pct is not None else "",
                })
                items.append({
                    "id": f"{name}:units",
                    "title": f"{name} · failed systemd units",
                    "status": unit_st,
                    "env": ename,
                    "value": len(failed_units),
                })
            except core.CollectorError as e:
                worst = "error"
                items.append({"id": f"{name}:unreachable", "title": f"{name} · {e}", "status": "error", "env": ename})
            except Exception as e:  # one broken host must not blank the whole panel
                worst = "error"
                items.append({"id": f"{name}:unreachable", "status": "error", "env": ename,
                              "title": f"{name} · host output rejected ({type(e).__name__})"})
    if checked == 0:
        return core.build_state("servers", "unknown", [], message="No servers configured in inventory.yaml", now=now)
    return core.build_state("servers", worst, items, stale_after_seconds=300, now=now)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Collect read-only SSH host health (S5.3).")
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--app-state-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    inv = core.check_inventory_approval(a.config_dir, a.app_state_dir)
    core.write_state(a.out_dir, collect(inv))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
