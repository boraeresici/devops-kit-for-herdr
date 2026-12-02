# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Public-safe summary of a decision document (S2.5).

    python3 scripts/ci/public_summary.py decision.json [--markdown]

CI logs, job summaries and artifacts of a public repo can be read by anyone. Detailed
findings (which rule fired on which file and line) tell an attacker what the scanners
catch and what they miss, so only this summary is published: outcome, reason codes,
finding counts per stage and severity, stage completeness, scores, waiver counts and
the hashes that identify the scanned content. The full decision stays out of public CI.
"""
from __future__ import annotations

import json
import re
import sys

OUTCOMES = {"reject", "review_detailed", "review_light"}
REASON = re.compile(r"[a-z_]{1,40}")
STAGES = ("skillspector", "skillshare", "llm", "semgrep")
STATUSES = {"complete", "incomplete", "invalid", "not_run"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "?")
HASH = re.compile(r"sha256-tree-v1:[0-9a-f]{64}")
SHA = re.compile(r"[0-9a-f]{40}")
SOURCE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
PATH = re.compile(r"(?!\.)[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,99}(/(?!\.)[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,99}){0,9}")


def _int(v, hi=10**6):
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= hi else None


def summarize(doc) -> dict:
    if not isinstance(doc, dict) or doc.get("outcome") not in OUTCOMES:
        raise ValueError("not a decision document")
    stages_in = doc.get("stages") if isinstance(doc.get("stages"), dict) else {}
    items = doc.get("findings", {}).get("items") if isinstance(doc.get("findings"), dict) else None
    items = items if isinstance(items, list) else []
    per_stage = {}
    for name in STAGES:
        st = stages_in.get(name) if isinstance(stages_in.get(name), dict) else {}
        counts = {sev: 0 for sev in SEVERITIES}
        for f in items:
            if isinstance(f, dict) and f.get("stage") == name:
                sev = f.get("severity") if f.get("severity") in SEVERITIES else "?"
                counts[sev] += 1
        entry = {"status": st.get("status") if st.get("status") in STATUSES else "not_run",
                 "findings": {k: v for k, v in counts.items() if v}}
        if _int(st.get("score"), 100) is not None:
            entry["score"] = st["score"]
        per_stage[name] = entry
    fs = doc.get("findings") if isinstance(doc.get("findings"), dict) else {}
    wv = doc.get("waivers") if isinstance(doc.get("waivers"), dict) else {}
    up = doc.get("upstream") if isinstance(doc.get("upstream"), dict) else {}
    return {
        "outcome": doc["outcome"],
        "approval_allowed": doc.get("approval_allowed") is True,
        "reasons": sorted(r for r in doc.get("reasons", []) if isinstance(r, str) and REASON.fullmatch(r))
        if isinstance(doc.get("reasons"), list) else [],
        "source_id": doc.get("source_id") if isinstance(doc.get("source_id"), str)
        and SOURCE.fullmatch(doc["source_id"]) else None,
        "upstream_commit": up.get("commit") if isinstance(up.get("commit"), str) and SHA.fullmatch(up["commit"])
        else None,
        # The upstream path is public in sources.yaml; it tells several skills of one source apart (RT1-09).
        "paths": sorted(p for p in up["paths"] if isinstance(p, str) and PATH.fullmatch(p))[:20]
        if isinstance(up.get("paths"), list) else [],
        "content_hash": doc.get("content_hash") if isinstance(doc.get("content_hash"), str)
        and HASH.fullmatch(doc["content_hash"]) else None,
        "stages": per_stage,
        "findings_total": _int(fs.get("total")),
        "unwaived_blocking": _int(fs.get("unwaived_blocking")),
        "waivers_applied": len(wv.get("applied")) if isinstance(wv.get("applied"), list) else 0,
    }


def markdown(s: dict) -> str:
    rows = "\n".join(f"| {n} | {e['status']} | {e.get('score', '–')} | "
                     f"{', '.join(f'{k} {v}' for k, v in e['findings'].items()) or '0'} |"
                     for n, e in s["stages"].items())
    return (f"### Skill scan: `{s['source_id']}` / `{', '.join(s['paths']) or '?'}` → **{s['outcome']}**\n\n"
            f"Reasons: {', '.join(s['reasons']) or 'none'} · approval allowed: {s['approval_allowed']} · "
            f"unwaived blocking: {s['unwaived_blocking']}\n\n"
            "| Stage | Status | Score | Findings by severity |\n|---|---|---|---|\n" + rows + "\n\n"
            f"Content `{s['content_hash']}` from commit `{s['upstream_commit']}`. "
            "Detailed findings are not published.\n")


def main(argv: list[str]) -> int:
    if not argv or argv[0].startswith("-"):
        print("usage: public_summary.py decision.json [--markdown]", file=sys.stderr)
        return 1
    try:
        with open(argv[0], encoding="utf-8") as f:
            s = summarize(json.load(f))
    except (OSError, ValueError):
        print("public-summary: unreadable decision document", file=sys.stderr)
        return 1
    print(markdown(s) if "--markdown" in argv[1:] else json.dumps(s, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
