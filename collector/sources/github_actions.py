#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Read-only GitHub Actions collector source (S5.3).

Uses a host-bound read-only token from scripts/secrets.py (`github` / `api.github.com` / `token`).
Strict egress: https://api.github.com only, no redirects, no env proxy.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import sys

from collector import core

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
ALLOWED_HOSTS = {"api.github.com"}


def _status_of(run: dict) -> str:
    st = str(run.get("status") or "")
    concl = str(run.get("conclusion") or "")
    if st != "completed":
        return "warn"
    if concl in ("success", "skipped", "neutral"):
        return "ok"
    if concl in ("failure", "timed_out", "action_required"):
        return "error"
    return "warn"


def collect(inventory: dict, *, token: str | None = None, http_get=core.http_get_json,
            now: dt.datetime | None = None) -> dict:
    gh = (inventory.get("sources") or {}).get("github_actions") or {}
    repos = [r for r in (gh.get("repos") or []) if isinstance(r, str) and REPO_RE.fullmatch(r)]
    if not repos:
        return core.build_state("github-actions", "unknown", [], message="No github_actions repos configured", now=now)

    headers = {"X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    items: list[dict] = []
    worst = "ok"
    failed = 0
    for repo in repos[:20]:
        url = f"https://api.github.com/repos/{repo}/actions/runs?per_page=5"
        try:
            data = http_get(url, allowed_hosts=ALLOWED_HOSTS, headers=headers)
        except core.AuthExpiredError:
            return core.build_state("github-actions", "auth_expired", items,
                                    message="GitHub token rejected or expired (rotate with scripts/secrets)", now=now)
        except core.UnreachableError as e:
            # One missing or renamed repo (404) must not hide the others.
            failed += 1
            worst = "error"
            items.append({"id": f"{repo}:unreachable", "title": f"{repo} · {e}", "status": "error"})
            continue

        runs = data.get("workflow_runs") if isinstance(data, dict) else []
        for run in (runs or [])[:5]:
            if not isinstance(run, dict):
                continue
            st = _status_of(run)
            if st == "error":
                worst = "error"
            elif st == "warn" and worst == "ok":
                worst = "warn"
            wf = str(run.get("name") or "workflow")
            branch = str(run.get("head_branch") or "")
            items.append({
                "id": f"{repo}:{run.get('id', 'run')}",
                "title": f"{repo} · {wf} ({branch})",
                "status": st,
                "value": str(run.get("conclusion") or run.get("status") or "unknown"),
                "time": run.get("updated_at") if isinstance(run.get("updated_at"), str) else None,
                "link": core.clean_link(run.get("html_url"), {"github.com"}),
            })
    if failed and failed == len(repos[:20]):
        return core.build_state("github-actions", "unreachable", items,
                                message="No configured repository could be reached", now=now)
    return core.build_state("github-actions", worst, items, stale_after_seconds=300, now=now)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Collect read-only GitHub Actions status (S5.3).")
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--app-state-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    inv = core.check_inventory_approval(a.config_dir, a.app_state_dir)
    sys.path.insert(0, os.path.join(core.REPO_ROOT, "scripts"))
    import secrets as sec
    token = None
    try:
        token = sec.get_secret(sec.default_backend(), a.app_state_dir, "github", "api.github.com", "token")
    except sec.SecretError as e:
        doc = core.build_state("github-actions", "auth_expired", [], message=str(e))
        core.write_state(a.out_dir, doc)
        return 0
    core.write_state(a.out_dir, collect(inv, token=token))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
