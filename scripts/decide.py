# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Decision policy for one scanned, quarantined skill (S2.4).

    python3 scripts/decide.py <scan-result.json> <fetch-report.json> --source-id ID
        [--path P] [--skill-dir DIR] [--prod-write] [--waivers FILE] [--now RFC3339] [--out FILE]

Outcomes: "reject", "review_detailed", "review_light". The policy never approves: a human
approval is recorded elsewhere and is allowed only when the outcome is not "reject".
- reject: a required stage is missing, incomplete or malformed; the scanned hash is not
  the fetched one; the license is not allowed or its review data is missing; a blocking
  finding (CRITICAL, or any finding of a stage whose verdict is DO_NOT_INSTALL /
  critical) without a valid waiver; a finding with an unknown rule id or severity.
- review_detailed: any finding, any applied waiver, production write capability, unknown
  capability, rich content, or no LLM stage (reject instead when policy.json sets
  require_llm); partial_analysis when skillshare skipped only listed text files (Terraform,
  HTML, CSV, config...): the reviewer reads those files by hand, and the LLM stage is required.
- review_light: none of the above. Scores are recorded but never decide anything.
Waivers (schemas/waivers.schema.json) unblock listed findings for one exact content hash
for at most 90 days. They never override an incomplete scan, a hash or a license problem.
The decision document holds validated fields only (no text from the skill) and is sorted.
Exit codes: 0 a decision was written (also for "reject"), 1 input error.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, os.path.join(HERE, "ci"))
import check_licenses as cl  # noqa: E402
import content_hash as ch  # noqa: E402

DECISION_VERSION = 1
PIPELINE_VERSION = 1
MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_ISSUES = 500
MAX_WAIVER_DAYS = 90
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")
RULE_ID = {"skillspector": re.compile(r"[A-Z]{1,4}[0-9]{1,3}"), "skillshare": re.compile(r"[a-z0-9][a-z0-9-]{0,79}"),
           "llm": SLUG, "semgrep": SLUG}
# Required stages and the field/values of their own verdict; the last value blocks.
REQUIRED = {"skillspector": ("recommendation", ("SAFE", "CAUTION", "DO_NOT_INSTALL")),
            "skillshare": ("label", ("clean", "low", "medium", "high", "critical"))}
OPTIONAL = ("llm", "semgrep")
HASH_RE = re.compile(r"sha256-tree-v1:[0-9a-f]{64}")
FILE_RE = re.compile(r"[A-Za-z0-9_.@+/-]{1,300}")
SHA_RE = re.compile(r"[0-9a-f]{40}")
REPO_RE = re.compile(r"https://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
BAD_CHARS = re.compile("[\x00-\x1f\x7f-\x9f​-‏ -‮⁦-⁩﻿]")
TIME_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]{1,9})?"
                     r"(Z|[+-][0-9]{2}:[0-9]{2})")
REJECT = {"incomplete_scan", "invalid_scan", "invalid_input", "invalid_fetch_report", "hash_mismatch",
          "license_not_allowed", "license_review", "blocking_finding", "blocking_verdict", "unknown_finding",
          "llm_required"}
# A Bash permission for any of these runs arbitrary code (shells, interpreters, package
# runners, remote or container exec), so it counts as broad, like Bash(*).
_ANY_CODE = (r"(sh|bash|zsh|dash|ksh|fish|sudo|su|doas|env|eval|exec|xargs|nohup|timeout|nice|"
             r"python[0-9.]*|pypy[0-9.]*|node|nodejs|deno|bun|perl|ruby|php|lua|tclsh|osascript|"
             r"awk|gawk|find|make|npx|npm|pnpm|yarn|uvx|uv|pip[0-9.]*|pipx|go|cargo|"
             r"ssh|scp|rsync|docker|podman|nerdctl|kubectl\s+exec|kubectl\s+debug|ansible|"
             r"ansible-playbook|terraform|curl|wget)")
SCRIPT_EXT = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".ps1", ".bat",
              ".cmd", ".go", ".rs", ".lua"}


class DecideError(Exception):
    pass


def _is_int(v, lo: int, hi: int) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _digest(obj) -> str | None:
    try:
        text = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        return None
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def parse_time(s) -> datetime | None:
    m = TIME_RE.fullmatch(s) if isinstance(s, str) else None
    if not m:
        return None
    tz = m.group(7)
    try:
        off = timedelta(0) if tz == "Z" else (-1 if tz[0] == "-" else 1) * timedelta(hours=int(tz[1:3]),
                                                                                      minutes=int(tz[4:6]))
        return datetime(*(int(x) for x in m.groups()[:6]), tzinfo=timezone(off))
    except ValueError:
        return None


def _findings(stage: str, data: dict) -> list[dict] | None:
    """Validated findings of one stage, or None when the list is malformed."""
    issues = data.get("issues")
    if not isinstance(issues, list) or len(issues) > MAX_ISSUES:
        return None
    out = []
    for it in issues:
        if not isinstance(it, dict):
            return None
        rid, sev, file, line = it.get("rule_id"), it.get("severity"), it.get("file"), it.get("line")
        if file is not None and not (isinstance(file, str) and FILE_RE.fullmatch(file)):
            return None
        if line is not None and not _is_int(line, 1, 10_000_000):
            return None
        out.append({"stage": stage, "file": file, "line": line, "blocking": False, "waived": False,
                    "rule_id": rid if isinstance(rid, str) and RULE_ID[stage].fullmatch(rid) else "?",
                    "severity": sev if isinstance(sev, str) and sev in SEVERITIES else "?"})
    return out


def _key(f: dict) -> tuple:
    return (f["stage"], f["rule_id"], f["file"], f["line"])


def _usable_waivers(doc, chash: str | None, now: datetime, max_days: int) -> tuple[list[dict], dict]:
    """Waivers valid right now for this content hash, and counts of the ignored ones by cause."""
    if doc is None:
        return [], {}
    if not (isinstance(doc, dict) and _is_int(doc.get("version"), 1, 1) and isinstance(doc.get("waivers"), list)):
        raise DecideError("waivers file has an unexpected structure")
    good, ignored = [], {}
    for w in doc["waivers"]:
        cause = _waiver_problem(w, chash, now, max_days)
        if cause:
            ignored[cause] = ignored.get(cause, 0) + 1
        else:
            good.append(w)
    return good, ignored


def _waiver_problem(w, chash: str | None, now: datetime, max_days: int) -> str | None:
    fields = {"content_hash", "findings", "reviewer", "reason", "created", "expires"}
    if not isinstance(w, dict) or set(w) != fields:
        return "invalid"
    for name, limit in (("reviewer", 100), ("reason", 500)):
        v = w[name]
        if not isinstance(v, str) or not v.strip() or len(v) > limit or BAD_CHARS.search(v):
            return "invalid"
    fs = w["findings"]
    if not isinstance(fs, list) or not 1 <= len(fs) <= 50:
        return "invalid"
    for f in fs:
        if not isinstance(f, dict) or set(f) != {"stage", "rule_id", "file", "line"}:
            return "invalid"
        if not (isinstance(f["stage"], str) and f["stage"] in RULE_ID and isinstance(f["rule_id"], str)
                and RULE_ID[f["stage"]].fullmatch(f["rule_id"])):
            return "invalid"
        if not (f["file"] is None or isinstance(f["file"], str) and FILE_RE.fullmatch(f["file"])):
            return "invalid"
        if not (f["line"] is None or _is_int(f["line"], 1, 10_000_000)):
            return "invalid"
    if not (isinstance(w["content_hash"], str) and HASH_RE.fullmatch(w["content_hash"])):
        return "invalid"
    created, expires = parse_time(w["created"]), parse_time(w["expires"])
    if created is None or expires is None:
        return "invalid"
    if expires <= created or expires - created > timedelta(days=max_days):
        return "invalid_period"
    if w["content_hash"] != chash:
        return "other_hash"
    if created > now:
        return "not_yet_valid"
    if now >= expires:
        return "expired"
    return None


def decide(scan, report, *, source_id: str, policy: dict, now: datetime, waivers=None, path: str | None = None,
           capabilities: dict | None = None) -> dict:
    """Builds the decision document. Raises DecideError only for input that is not usable at all."""
    if not isinstance(scan, dict) or not isinstance(report, dict):
        raise DecideError("scan result and fetch report must be JSON objects")
    if not isinstance(source_id, str) or report.get("id") != source_id:
        raise DecideError("fetch report is not for this source id")
    if not (isinstance(policy, dict) and _is_int(policy.get("version"), 1, 10**6)
            and isinstance(policy.get("require_llm"), bool) and _is_int(policy.get("max_waiver_days"), 1, MAX_WAIVER_DAYS)):
        raise DecideError("policy file is invalid")
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise DecideError("evaluation time must carry a time zone")
    reasons: set[str] = set()
    inputs = {"scan": _digest(scan), "fetch_report": _digest(report), "policy": _digest(policy),
              "waivers": None if waivers is None else _digest(waivers)}
    if None in (inputs["scan"], inputs["fetch_report"]) or (waivers is not None and inputs["waivers"] is None):
        reasons.add("invalid_input")

    # --- scan result: structure, completeness, findings (fail closed) ---
    chash = scan.get("content_hash")
    if not (isinstance(chash, str) and HASH_RE.fullmatch(chash)):
        chash = None
        reasons.add("invalid_scan")
    if not _is_int(scan.get("pipeline"), PIPELINE_VERSION, PIPELINE_VERSION):
        reasons.add("invalid_scan")
    if scan.get("complete") is not True:
        reasons.add("incomplete_scan")
    stages = scan.get("stages") if isinstance(scan.get("stages"), dict) else {}
    findings: list[dict] = []
    stage_out: dict = {}
    for name, (field, verdicts) in REQUIRED.items():
        st = stages.get(name)
        if not isinstance(st, dict) or st.get("complete") is not True:
            reasons.add("incomplete_scan")
            stage_out[name] = {"status": "incomplete"}
            continue
        fs, score, verdict = _findings(name, st), st.get("score"), st.get(field)
        if fs is None or not _is_int(score, 0, 100) or not (isinstance(verdict, str) and verdict in verdicts):
            reasons.add("invalid_scan")
            stage_out[name] = {"status": "invalid"}
            continue
        stage_out[name] = {"status": "complete", "score": score, field: verdict, "findings": len(fs)}
        if name == "skillshare" and "unanalyzed_files" in st:
            un = st["unanalyzed_files"]
            if not (isinstance(un, list) and len(un) <= 50
                    and all(isinstance(x, str) and FILE_RE.fullmatch(x) and not x.startswith("/")
                            and ".." not in x.split("/") for x in un) and len(set(un)) == len(un)):
                reasons.add("invalid_scan")
                stage_out[name] = {"status": "invalid"}
                continue
            if un:
                # Decision B: skipped text files go to detailed review, read by hand; the LLM
                # stage is then required whatever the policy says.
                reasons.add("partial_analysis")
                stage_out[name]["unanalyzed_files"] = sorted(un)
        if verdict == verdicts[-1]:           # the whole stage blocks: every finding needs a waiver
            for f in fs:
                f["blocking"] = True
            if not fs:
                reasons.add("blocking_verdict")
        findings += fs
    for name in OPTIONAL:
        st = stages.get(name)
        if not isinstance(st, dict) or st.get("status") == "not_run":
            stage_out[name] = {"status": "not_run"}
            continue
        fs = _findings(name, st) if st.get("complete") is True else None
        if fs is None:                        # it ran but failed, or its output is not understood
            reasons.add("incomplete_scan")
            stage_out[name] = {"status": "incomplete"}
            continue
        stage_out[name] = {"status": "complete", "findings": len(fs)}
        findings += fs
    llm_missing = stage_out["llm"]["status"] == "not_run"
    if llm_missing:
        reasons.add("llm_required" if policy["require_llm"] or "partial_analysis" in reasons
                    else "llm_stage_missing")

    # --- blocking findings and waivers ---
    good, ignored = _usable_waivers(waivers, chash, now, policy["max_waiver_days"])
    cover = {}
    for w in good:
        for f in w["findings"]:
            cover.setdefault(_key(f), w)
    applied = {}
    for f in findings:
        if "?" in (f["rule_id"], f["severity"]):
            f["blocking"] = True
            reasons.add("unknown_finding")    # not understood: cannot be waived
            continue
        f["blocking"] = f["blocking"] or f["severity"] == "CRITICAL"
        if f["blocking"] and _key(f) in cover:
            w = cover[_key(f)]
            f["waived"] = True
            applied[_digest(w)] = w
            reasons.add("waived_finding")
        elif f["blocking"]:
            reasons.add("blocking_finding")
    if findings:
        reasons.add("has_findings")

    # --- fetch report: provenance, hash, license (a pre-filter; the human still reviews it) ---
    repo, commit, lic = report.get("repo"), report.get("commit"), report.get("license")
    hashes = report.get("content_hash")
    if not (isinstance(repo, str) and REPO_RE.fullmatch(repo) and isinstance(commit, str) and SHA_RE.fullmatch(commit)
            and isinstance(hashes, dict) and all(isinstance(p, str) and FILE_RE.fullmatch(p) for p in hashes)):
        reasons.add("invalid_fetch_report")
        repo = commit = None
        hashes = {}
    paths = sorted(p for p, h in hashes.items() if chash is not None and h == chash and path in (None, p))
    caps = capabilities if isinstance(capabilities, dict) else {}
    if not paths or ("skill_hash" in caps and caps["skill_hash"] != chash):
        reasons.add("hash_mismatch")
    if not (isinstance(lic, str) and lic in cl.ALLOWED):
        reasons.add("license_not_allowed")
        lic = None
    review = report.get("license_review")
    entries_ok = isinstance(review, list) and review and all(
        isinstance(e, dict) and isinstance(e.get("file"), str)
        and (isinstance(e.get("copyright"), list) or e.get("notice") is True) for e in review)
    if not entries_ok or not any(isinstance(e.get("copyright"), list) for e in review):
        reasons.add("license_review")

    # --- capability (decision D1): production write always needs detailed review + hardware approval ---
    tools = caps.get("allowed_tools") if caps.get("allowed_tools") in ("restricted", "broad") else "unknown"
    prod_write = caps.get("prod_write") is not False or tools == "broad"  # missing: assume prod write
    if prod_write:
        reasons.add("prod_write")
    elif tools == "unknown":
        reasons.add("capability_unknown")
    # RT1-03: static scanners miss paraphrased, split or data-borne payloads; only plain text
    # without links, scripts or other files may reach review_light.
    if caps.get("content") != "text_only":
        reasons.add("rich_content")

    outcome = "reject" if reasons & REJECT else "review_detailed" if reasons else "review_light"
    findings.sort(key=lambda f: (f["stage"], f["file"] or "", f["line"] or 0, f["rule_id"], f["severity"]))
    return {
        "decision_version": DECISION_VERSION,
        "policy_version": policy["version"],
        "policy": {"require_llm": policy["require_llm"], "max_waiver_days": policy["max_waiver_days"]},
        "evaluated_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_id": source_id,
        "upstream": {"repo": repo, "commit": commit, "paths": paths},
        "license": lic,
        "content_hash": chash,
        "outcome": outcome,
        "approval_allowed": outcome != "reject",
        "reasons": sorted(reasons),
        "stages": stage_out,
        "findings": {"total": len(findings), "blocking": sum(f["blocking"] for f in findings),
                     "waived": sum(f["waived"] for f in findings),
                     "unwaived_blocking": sum(f["blocking"] and not f["waived"] for f in findings),
                     "items": findings},
        "waivers": {"applied": [{"digest": d, "reviewer": w["reviewer"], "created": w["created"],
                                 "expires": w["expires"]} for d, w in sorted(applied.items())],
                    "ignored": dict(sorted(ignored.items()))},
        "flags": {"requires_hardware_approval": prod_write or tools == "unknown", "prod_write": prod_write,
                  "allowed_tools": tools, "llm_stage_missing": llm_missing, "license_needs_human_review": True},
        "inputs": inputs,
    }


# Capability check (RT1-02). Allow-list, not deny-list: only these count as read-only.
READ_ONLY_TOOLS = {"Read", "Grep", "Glob", "LS"}
# No Bash grant counts as read-only (RT1 review): "git show --output=", "kubectl get --kubeconfig"
# with an exec plugin, "terraform plan" external data sources all write files or run code.
FRONT_MATTER_KEYS = {"name", "description", "allowed-tools", "license", "version", "metadata", "compatibility"}
TEXT_EXT = {".md", ".txt"}
MAX_TEXT_ONLY_FILES = 20
# Any scheme, "www.", a bare host with a path, or an IP literal makes content "rich" (RT1 review).
URL = re.compile(rb"(?i)[a-z][a-z0-9+.-]*://|www\.|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}/|"
                 rb"\b\d{1,3}(?:\.\d{1,3}){3}\b|\[[0-9a-f:]+\]")
MAX_TEXT_READ = 2 * 1024 * 1024
# Line breaks other parsers honour but PyYAML 1.1 or str.split("\n") may not (RT1 review, issue 2).
ODD_BREAKS = re.compile("[\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")


def _yaml_mapping(text: str):
    """Front matter as a plain mapping, or None if it is anything else (duplicate or merge keys,
    tags, anchors, non-scalar values where scalars belong): None means "broad"."""
    try:
        import yaml
    except ImportError:
        return None

    class Strict(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        out = {}
        for k_node, v_node in node.value:
            if k_node.tag == "tag:yaml.org,2002:merge":
                raise yaml.YAMLError("merge key")
            k = loader.construct_object(k_node, deep=deep)
            if not isinstance(k, str) or k in out:
                raise yaml.YAMLError("bad or duplicate key")
            out[k] = loader.construct_object(v_node, deep=deep)
        return out
    Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        # Anchors, aliases and explicit tags: refuse rather than reason about them.
        for ev in yaml.parse(text, Loader=Strict):
            if isinstance(ev, yaml.AliasEvent) or getattr(ev, "anchor", None):
                return None
            tag, implicit = getattr(ev, "tag", None), getattr(ev, "implicit", None)
            if tag is not None and not (implicit is True or (isinstance(implicit, tuple) and any(implicit))):
                return None
        doc = yaml.load(text, Loader=Strict)
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


def _tools_restricted(value) -> bool:
    """True only if every granted tool is on the read-only allow-list."""
    if isinstance(value, str):
        items = [t.strip() for t in re.split(r",(?![^()]*\))", value)]
    elif isinstance(value, list) and all(isinstance(t, str) for t in value):
        items = [t.strip() for t in value]
    else:
        return False
    if not items or any(not t for t in items):
        return False
    for t in items:
        if t in READ_ONLY_TOOLS:
            continue
        return False  # any Bash(...), Write, Edit, WebFetch, Task, mcp__..., paths, globs
    return True


def inspect_skill(skill_dir: str) -> dict:
    """Capability hints from the skill folder. Fail closed: anything not positively understood
    is "broad". Also reports whether the skill is plain text without links ("content":
    "text_only"), the only kind that may reach review_light (RT1-03). Nothing is copied."""
    try:
        skill_hash = ch.tree_hash(skill_dir)
        with open(os.path.join(skill_dir, "SKILL.md"), "rb") as f:
            raw = f.read(1024 * 1024 + 1)
    except (ch.ContentHashError, OSError):
        raise DecideError("skill folder cannot be read") from None
    has_scripts, rich, files = False, False, 0
    for dirpath, _, names in os.walk(skill_dir):
        for n in names:
            files += 1
            full = os.path.join(dirpath, n)
            parts = os.path.relpath(full, skill_dir).lower().split(os.sep)
            ext = os.path.splitext(n)[1].lower()
            if (set(parts[:-1]) & {"scripts", "bin"} or ext in SCRIPT_EXT
                    or os.stat(full, follow_symlinks=False).st_mode & 0o111):
                has_scripts = True
            if ext not in TEXT_EXT or n.startswith("."):
                rich = True
            else:
                with open(full, "rb") as f:
                    data = f.read(MAX_TEXT_READ + 1)
                if len(data) > MAX_TEXT_READ or URL.search(data):
                    rich = True
    content = "rich" if rich or has_scripts or files > MAX_TEXT_ONLY_FILES else "text_only"
    text = raw.decode("utf-8", errors="replace")
    if ODD_BREAKS.search(text.replace("\r\n", "\n")):
        return {"skill_hash": skill_hash, "allowed_tools": "broad", "content": content}
    lines = text.lstrip("\ufeff").replace("\r\n", "\n").split("\n")
    end = next((i for i, ln in enumerate(lines[1:], 1) if ln.rstrip() == "---"), None)
    broad = {"skill_hash": skill_hash, "allowed_tools": "broad", "content": content}
    if len(raw) > 1024 * 1024 or "\ufffd" in text or not lines or lines[0].rstrip() != "---" or end is None:
        return broad
    fm = "\n".join(lines[1:end])
    if len(fm) > 64 * 1024:
        return broad
    meta = _yaml_mapping(fm)
    if meta is None or set(meta) - FRONT_MATTER_KEYS:
        return broad  # unparseable, or keys such as hooks/agent/context that grant behaviour
    if "metadata" in meta and not (isinstance(meta["metadata"], dict)
                                   and all(isinstance(v, (str, int, float, bool)) for v in meta["metadata"].values())):
        return broad
    # Inline commands anywhere in SKILL.md, also in front matter values and ```! fences.
    if has_scripts or "!`" in text or re.search(r"(?m)^\s*(?:`{3,}|~{3,})\s*!", text):
        return broad  # scripts, executables and inline !`command` lines run code whatever the tools say
    if "allowed-tools" in meta:
        tools = "restricted" if _tools_restricted(meta["allowed-tools"]) else "broad"
    else:
        tools = "restricted"  # no extra permissions are granted to a text-only skill
    return {"skill_hash": skill_hash, "allowed_tools": tools, "content": content}


def _no_dupes(pairs):
    d = dict(pairs)
    if len(d) != len(pairs):
        raise ValueError("duplicate key")
    return d


def _reject_constant(name):
    raise ValueError("non-finite number")


def load_json(path: str, what: str):
    try:
        with open(path, "rb") as f:
            raw = f.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise DecideError(f"{what} is too large")
        return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant, object_pairs_hook=_no_dupes)
    except OSError as e:
        raise DecideError(f"{what} cannot be read ({type(e).__name__})") from None
    except (ValueError, RecursionError):
        raise DecideError(f"{what} is not valid JSON") from None


def load_waivers(path: str):
    """JSON or YAML (.yaml/.yml; timestamps stay strings), checked against the schema."""
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml  # pyyaml, pinned in CI
        except ImportError:
            raise DecideError("YAML waivers need pyyaml (or use a .json waivers file)") from None

        class Loader(yaml.SafeLoader):
            pass
        Loader.yaml_implicit_resolvers = {
            k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:timestamp"]
            for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
        try:
            with open(path, "rb") as f:
                raw = f.read(MAX_INPUT_BYTES + 1)
            if len(raw) > MAX_INPUT_BYTES:
                raise DecideError("waivers file is too large")
            doc = yaml.load(raw.decode("utf-8"), Loader=Loader)  # noqa: S506 (a SafeLoader subclass)
        except OSError as e:
            raise DecideError(f"waivers file cannot be read ({type(e).__name__})") from None
        except (ValueError, RecursionError, yaml.YAMLError):
            raise DecideError("waivers file is not valid YAML") from None
    else:
        doc = load_json(path, "waivers file")
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        raise DecideError("checking waivers needs jsonschema>=4 (pip install 'jsonschema==4.*')") from None
    with open(os.path.join(HERE, "..", "schemas", "waivers.schema.json"), encoding="utf-8") as f:
        errors = list(Draft202012Validator(json.load(f)).iter_errors(doc))
    if errors:
        raise DecideError(f"waivers file invalid ({len(errors)} schema error(s))")
    return doc


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Decision policy for one scanned skill (never approves).")
    ap.add_argument("scan_result")
    ap.add_argument("fetch_report")
    ap.add_argument("--source-id", required=True)
    ap.add_argument("--path", help="upstream path of this skill in the fetch report")
    ap.add_argument("--skill-dir", help="quarantined skill folder (capability check); without it "
                                        "the capability is unknown and detailed review is forced")
    ap.add_argument("--prod-write", choices=("true", "false"),
                    help="declared in sources.yaml; if not given the skill counts as writing to production")
    ap.add_argument("--waivers")
    ap.add_argument("--policy", default=os.path.join(HERE, "policy.json"))
    ap.add_argument("--now", help="evaluation time (RFC3339), for reproducible output")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        now = parse_time(a.now) if a.now else datetime.now(timezone.utc)
        if now is None:
            raise DecideError("--now is not an RFC3339 time")
        caps = inspect_skill(a.skill_dir) if a.skill_dir else {}
        caps["prod_write"] = a.prod_write != "false"
        doc = decide(load_json(a.scan_result, "scan result"), load_json(a.fetch_report, "fetch report"),
                     source_id=a.source_id, policy=load_json(a.policy, "policy file"), now=now, path=a.path,
                     waivers=load_waivers(a.waivers) if a.waivers else None, capabilities=caps)
        text = json.dumps(doc, indent=2, sort_keys=True, allow_nan=False)
        if a.out:
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
        else:
            print(text)
    except DecideError as e:
        print(f"decide: {cl.safe(str(e))}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"decide: {type(e).__name__}", file=sys.stderr)
        return 1
    except Exception as e:  # no traceback with skill-derived data
        print(f"decide: unexpected {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
