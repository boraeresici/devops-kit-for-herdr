#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Read-only Sentry unresolved issues collector source (S5.3).

Uses a host-bound read-only token from scripts/secrets.py (`sentry` / `sentry.io` / `token`).
Only counts and sanitized single-line titles enter state; raw stack traces/logs never enter.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys

from collector import core

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
ALLOWED_HOSTS = {"sentry.io"}


def _issue_link(raw, org: str) -> str | None:
    """Sentry permalinks are https://<org>.sentry.io/...; only this org's host or sentry.io pass."""
    return core.clean_link(raw, {"sentry.io", f"{org}.sentry.io"})


def collect(inventory: dict, *, token: str | None = None, http_get=core.http_get_json,
            now: dt.datetime | None = None) -> dict:
    cfg = (inventory.get("sources") or {}).get("sentry") or {}
    org = str(cfg.get("org") or "")
    projects = [p for p in (cfg.get("projects") or []) if isinstance(p, str) and SLUG_RE.fullmatch(p)]
    if not (SLUG_RE.fullmatch(org) and projects):
        return core.build_state("sentry", "unknown", [], message="Sentry org/projects not configured", now=now)

    headers = {"Authorization": f"Bearer {token}"} if token else {}
    items: list[dict] = []
    worst = "ok"
    for proj in projects[:10]:
        url = f"https://sentry.io/api/0/projects/{org}/{proj}/issues/?query=is:unresolved&limit=15"
        try:
            data = http_get(url, allowed_hosts=ALLOWED_HOSTS, headers=headers)
        except core.AuthExpiredError:
            return core.build_state("sentry", "auth_expired", items,
                                    message="Sentry token rejected or expired (rotate with scripts/secrets)", now=now)
        except core.UnreachableError as e:
            return core.build_state("sentry", "unreachable", items, message=str(e), now=now)

        if not isinstance(data, list):
            continue
        for issue in data[:15]:
            if not isinstance(issue, dict):
                continue
            level = str(issue.get("level") or "error")
            st = "error" if level in ("fatal", "error") else "warn" if level == "warning" else "ok"
            if st == "error":
                worst = "error"
            elif st == "warn" and worst == "ok":
                worst = "warn"
            short_id = str(issue.get("shortId") or issue.get("id") or "issue")
            title = str(issue.get("title") or short_id)
            count = issue.get("count")
            items.append({
                "id": f"{proj}:{short_id}",
                "title": f"[{proj}] {title}",
                "status": st,
                "value": int(count) if isinstance(count, (int, str)) and str(count).isdigit() else 1,
                "unit": "events",
                "time": issue.get("lastSeen") if isinstance(issue.get("lastSeen"), str) else None,
                "link": _issue_link(issue.get("permalink"), org),
            })
    return core.build_state("sentry", worst, items, stale_after_seconds=300, now=now)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Collect read-only Sentry unresolved issues (S5.3).")
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--app-state-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    inv = core.check_inventory_approval(a.config_dir, a.app_state_dir)
    sys.path.insert(0, os.path.join(core.REPO_ROOT, "scripts"))
    import secrets as sec
    try:
        token = sec.get_secret(sec.default_backend(), a.app_state_dir, "sentry", "sentry.io", "token")
    except sec.SecretError as e:
        core.write_state(a.out_dir, core.build_state("sentry", "auth_expired", [], message=str(e)))
        return 0
    core.write_state(a.out_dir, collect(inv, token=token))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
