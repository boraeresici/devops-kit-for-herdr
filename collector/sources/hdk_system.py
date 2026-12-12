#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Read-only local hdk control-plane overview source (S5.3 / S6.4).

Writes ~/.config/hdk/state/hdk-system.json summarizing:
- Inventory approval integrity (approved-hosts.json)
- Secret expiry countdowns from secrets-meta.json (days left ONLY — NEVER secret values)
- Installed hdk skills count (installed.json)
- Registered declarative widgets count (widgets.json)

Zero network access, zero secret values read, zero writes outside state/hdk-system.json.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys

from collector import core

WARN_EXPIRY_DAYS = 14


def _load_json_safe(path: str) -> dict | None:
    if not os.path.isfile(path) or os.path.islink(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            doc = json.load(f)
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError):
        return None


def collect(config_dir: str, app_state_dir: str, *, now: dt.datetime | None = None) -> dict:
    t = core.now_utc(now)
    items: list[dict] = []
    worst = "ok"

    def bump(st: str) -> None:
        nonlocal worst
        if st == "error":
            worst = "error"
        elif st == "warn" and worst == "ok":
            worst = "warn"

    # 1. Inventory approval check
    try:
        core.check_inventory_approval(config_dir, app_state_dir)
        items.append({"id": "sys:inventory", "title": "Inventory approval", "status": "ok", "value": "approved"})
    except core.CollectorError as e:
        bump("error")
        items.append({"id": "sys:inventory", "title": f"Inventory: {e}", "status": "error", "value": "unapproved"})

    # 2. Installed verified skills count
    inst = _load_json_safe(os.path.join(app_state_dir, "installed.json"))
    if inst is None:
        items.append({"id": "sys:skills", "title": "Installed hdk skills", "status": "unknown", "value": 0, "unit": "skills"})
    else:
        items.append({"id": "sys:skills", "title": "Installed hdk skills", "status": "ok", "value": len(inst), "unit": "skills"})

    # 3. Registered declarative widgets count
    wdoc = _load_json_safe(os.path.join(config_dir, "widgets.json"))
    wcount = len(wdoc.get("widgets", {})) if isinstance(wdoc, dict) and isinstance(wdoc.get("widgets"), dict) else 0
    items.append({"id": "sys:widgets", "title": "Registered widgets", "status": "ok" if wcount > 0 else "warn", "value": wcount, "unit": "widgets"})
    if wcount == 0:
        bump("warn")

    # 4. Secret expiry countdowns (metadata ONLY — never touches keychain values)
    meta = _load_json_safe(os.path.join(app_state_dir, "secrets-meta.json"))
    entries = meta.get("entries", {}) if isinstance(meta, dict) and isinstance(meta.get("entries"), dict) else {}
    if not entries:
        items.append({"id": "sys:secrets", "title": "Keychain tokens registered", "status": "warn", "value": 0, "unit": "tokens"})
        bump("warn")
    else:
        for key in sorted(entries):
            e = entries[key]
            if not isinstance(e, dict):
                continue
            src = str(e.get("source") or "secret")
            host = str(e.get("host") or "")
            name = str(e.get("name") or "")
            exp_s = str(e.get("expires_at") or "")
            try:
                exp = dt.datetime.fromisoformat(exp_s.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
                days = (exp - t).days
                if t >= exp:
                    st, val, unit = "error", "EXPIRED", ""
                elif days <= WARN_EXPIRY_DAYS:
                    st, val, unit = "warn", days, "days"
                else:
                    st, val, unit = "ok", days, "days"
            except ValueError:
                st, val, unit = "error", "invalid-exp", ""
            bump(st)
            items.append({
                "id": f"secret:{src}:{name}",
                "title": f"Token {src}/{name} ({host})",
                "status": st,
                "value": val,
                "unit": unit,
            })

    return core.build_state("hdk-system", worst, items, stale_after_seconds=300, now=t)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Collect read-only local hdk system summary.")
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--app-state-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args(argv)
    doc = collect(a.config_dir, a.app_state_dir)
    core.write_state(a.out_dir, doc)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
