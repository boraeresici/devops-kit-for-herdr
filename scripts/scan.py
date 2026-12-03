# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Scan pipeline for one quarantined skill (S2.3).

    python3 scripts/scan.py <skill-dir> [--out result.json] [--cache-dir reports/cache] [--no-cache]

Stages (all in the scanner jail from scan_static.py, all offline):
  skillspector  static SkillSpector (scan_static.scan)
  skillshare    `skillshare audit` (pinned CLI)
  llm           SkillSpector with its LLM analyzers, only when HDK_LLM_PROVIDER is set
                (anthropic | openrouter; CI secret, D9). Same offline jail; model calls go
                through scripts/lib/llm_proxy.py on the host, which holds the key.
Not yet: semgrep. Stages that did not run are listed as "not_run" for the policy (S2.4).

The result is keyed by the skill's sha256-tree-v1 content hash plus the tool pins, and
cached under --cache-dir; a cached result is reused only if every key part matches.
Only validated, structured fields are kept from each tool (no text from the skill).
Exit codes: 0 pipeline ran (read `complete`; 0 does NOT mean safe), 1 error.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "lib"))
import content_hash as ch  # noqa: E402
import scan_static as ss  # noqa: E402

PIPELINE_VERSION = 1
with open(os.path.join(HERE, "pins.json"), encoding="utf-8") as _f:
    PINS = json.load(_f)

SS_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
SS_LABELS = {"clean", "low", "medium", "high", "critical"}
SS_ANALYZERS = {"static", "dataflow", "tier", "integrity", "structure", "cross-skill"}
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,79}")


def default_skillshare() -> str:
    base = os.environ.get("HDK_TOOLS") or os.path.join(os.path.expanduser("~"), ".local", "share", "hdk")
    return os.path.join(base, "skillshare", "bin", "skillshare")


def summarize_skillshare(report, skill_dir: str) -> dict:
    """Validated fields from `skillshare audit --format json` for one path."""
    if not isinstance(report, dict) or not isinstance(report.get("results"), list):
        raise ss.ScanError("unexpected skillshare report")
    results = report["results"]
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    r = results[0] if len(results) == 1 and isinstance(results[0], dict) else {}
    raw = r.get("findings") if isinstance(r.get("findings"), list) else []
    if len(raw) > ss.MAX_ISSUES:
        raise ss.ScanError("too many findings in skillshare report")
    findings = []
    for f in raw:
        if not isinstance(f, dict):
            continue
        conf = f.get("confidence")
        findings.append({
            "rule_id": f["ruleId"] if isinstance(f.get("ruleId"), str) and SLUG.fullmatch(f["ruleId"]) else "?",
            "pattern": f["pattern"] if isinstance(f.get("pattern"), str) and SLUG.fullmatch(f["pattern"]) else "?",
            "severity": f.get("severity") if f.get("severity") in SS_SEVERITIES else "?",
            "analyzer": f.get("analyzer") if f.get("analyzer") in SS_ANALYZERS else "?",
            "confidence": round(float(conf), 2) if isinstance(conf, (int, float)) and not isinstance(conf, bool)
            and 0 <= conf <= 1 else None,
            "file": ss._real_file(skill_dir, f.get("file")),
            "line": ss._int(f.get("line"), 1, 10_000_000),
        })
    analyzability = r.get("analyzability")
    clean = (len(results) == 1 and ss._int(summary.get("scanErrors"), 0, 0) == 0
             and ss._int(r.get("binaryFiles"), 0, 0) == 0 and ss._int(r.get("oversizedFiles"), 0, 0) == 0)
    skipped = ss._int(r.get("skippedFiles"), 0, 100_000)
    complete = clean and analyzability == 1 and skipped == 0
    unanalyzed: list[str] = []
    if clean and not complete and skipped:
        # Partial analysis (decision B, 2026-12-03): skillshare skips some plain text formats
        # (Terraform, HTML, CSV, config...). The stage still counts as complete when every
        # skipped file is accounted for by that list; decide.py then sends the skill to detailed
        # review with reason partial_analysis, and the reviewer reads those files by hand.
        eligible = partial_files(skill_dir)
        if eligible is not None and len(eligible) == skipped:
            complete, unanalyzed = True, eligible
    label = r.get("riskLabel")
    return {
        "tool": {"name": "skillshare", "tag": PINS["skillshare"]["tag"], "mode": "audit"},
        "complete": complete,
        "unanalyzed_files": unanalyzed,
        "score": ss._int(r.get("riskScore"), 0, 100),
        "label": label if label in SS_LABELS else None,
        "issues": sorted(findings, key=lambda i: (i["file"] or "", i["line"] or 0, i["rule_id"])),
    }


# Text formats the pinned skillshare skips and a person can read (checked against v0.31.0 in
# tests/test_scan_pipeline.py). No scripts or build files: those must be analysed.
PARTIAL_EXT = {".tf", ".tfvars", ".hcl", ".html", ".htm", ".csv", ".tsv", ".xml", ".ini", ".conf", ".cfg",
               ".tpl", ".tmpl", ".gotmpl", ".j2", ".properties", ".rego", ".jsonnet", ".sql"}
PARTIAL_NAMES = {".env.example"}
MAX_PARTIAL_FILES = 50
MAX_PARTIAL_BYTES = 256 * 1024


def partial_files(skill_dir: str) -> list[str] | None:
    """Files of the skill that skillshare cannot analyse but a reviewer can read, or None if
    any of them is not plain, valid UTF-8 text of a listed type in a visible folder."""
    out = []
    for dirpath, dirs, names in os.walk(skill_dir):
        dirs.sort()
        for n in sorted(names):
            rel = os.path.relpath(os.path.join(dirpath, n), skill_dir)
            low = n.lower()
            if not (os.path.splitext(low)[1] in PARTIAL_EXT or low in PARTIAL_NAMES):
                continue
            parts = rel.split(os.sep)
            if any(p.startswith(".") for p in parts[:-1]) or (n.startswith(".") and low not in PARTIAL_NAMES):
                return None
            full = os.path.join(dirpath, n)
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o111 or st.st_size > MAX_PARTIAL_BYTES:
                return None
            with open(full, "rb") as f:
                data = f.read()
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                return None
            if b"\x00" in data:
                return None
            out.append("/".join(parts))
    if len(out) > MAX_PARTIAL_FILES:
        return None
    return out


def scan_skillshare(skill_dir: str, binary: str) -> dict:
    skill_dir = ss.check_skill_dir(skill_dir)
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        raise ss.ScanError("skillshare not installed (run scripts/install_skillshare.sh)")
    tool_dir = os.path.dirname(os.path.dirname(os.path.abspath(binary)))   # .../skillshare
    # skillshare prints JSON on stdout; inside the jail it is redirected to /work/report.json.
    cmd = ["/bin/sh", "-c", 'exec "$0" audit /skill --format json --no-tui -y > /work/report.json', binary]
    rc, data = ss.run_jailed(tool_dir, "-", skill_dir, cmd, "/usr/bin/python3")
    # skillshare exits 1 when a finding reaches its block threshold; other codes are errors.
    if rc not in (0, 1) or not data:
        raise ss.ScanError(f"skillshare audit failed (exit {rc})")
    return summarize_skillshare(ss.load_report(data), skill_dir)


def cache_key(content_hash: str, llm: str | None = None) -> str:
    parts = {"content_hash": content_hash, "pipeline": PIPELINE_VERSION,
             "skillspector": PINS["skillspector"]["commit"], "skillshare": PINS["skillshare"]["commit"],
             "llm": llm}
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def run(skill_dir: str, *, skillspector: str, skillshare: str, cache_dir: str | None,
        environ: dict | None = None) -> dict:
    skill_dir = ss.check_skill_dir(skill_dir)
    environ = os.environ if environ is None else environ
    provider = environ.get("HDK_LLM_PROVIDER") or None
    llm_id = f"{provider}:{environ.get('HDK_LLM_MODEL') or 'default'}" if provider else None
    try:
        chash = ch.tree_hash(skill_dir)
    except ch.ContentHashError as e:
        raise ss.ScanError(f"content hash failed: {e}") from None
    key = cache_key(chash, llm_id)
    path = os.path.join(cache_dir, key + ".json") if cache_dir else None
    if path and os.path.isfile(path) and not os.path.islink(path):
        try:
            with open(path, encoding="utf-8") as f:
                cached = json.load(f, parse_constant=ss._reject_constant)
            if isinstance(cached, dict) and cached.get("cache_key") == key and cached.get("content_hash") == chash:
                cached["cached"] = True
                return cached
        except (OSError, ValueError):
            pass  # a broken cache entry is ignored and rewritten
    stages = {
        "skillspector": ss.scan(skill_dir, skillspector),
        "skillshare": scan_skillshare(skill_dir, skillshare),
        "llm": ss.scan(skill_dir, skillspector, llm_provider=provider, environ=environ) if provider
        else {"status": "not_run", "reason": "HDK_LLM_PROVIDER not set (LLM stage runs in CI only, D9)"},
        "semgrep": {"status": "not_run", "reason": "not configured yet"},
    }
    # The skill must not have changed while it was being scanned.
    if ch.tree_hash(skill_dir) != chash:
        raise ss.ScanError("skill changed during the scan")
    result = {
        "pipeline": PIPELINE_VERSION,
        "content_hash": chash,
        "cache_key": key,
        "complete": all(stages[s]["complete"] for s in ("skillspector", "skillshare")),
        "stages": stages,
        "cached": False,
    }
    if path and result["complete"] and all(st.get("complete") is not False for st in stages.values()):
        os.makedirs(cache_dir, mode=0o700, exist_ok=True)
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(result, f, sort_keys=True, allow_nan=False)
        os.replace(tmp, path)
    return result


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Scan pipeline for one quarantined skill.")
    ap.add_argument("skill_dir")
    ap.add_argument("--out")
    ap.add_argument("--cache-dir", default=os.path.join(HERE, "..", "reports", "cache"))
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--skillspector", default=ss.default_binary())
    ap.add_argument("--skillshare", default=default_skillshare())
    a = ap.parse_args(argv)
    try:
        result = run(a.skill_dir, skillspector=a.skillspector, skillshare=a.skillshare,
                     cache_dir=None if a.no_cache else a.cache_dir)
        text = json.dumps(result, indent=2, sort_keys=True, allow_nan=False)
        if a.out:
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
        else:
            print(text)
    except ss.ScanError as e:
        print(f"scan: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"scan: {type(e).__name__}", file=sys.stderr)
        return 1
    except Exception as e:  # no traceback with skill-derived data
        print(f"scan: unexpected {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
