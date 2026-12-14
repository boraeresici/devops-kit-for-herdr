#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""hdk local collector core: sanitization, strict HTTPS egress, atomic state writing, isolation (S5).

Security properties (THREAT_MODEL TB1/TB2/TB4):
- All text from external sources is sanitized before writing: C0/C1, zero-width, bidi, BOM,
  and lone surrogates are removed (matching schemas/state.schema.json and hdk-state/validate.js),
  and secret/PII patterns are scrubbed.
- HTTPS client verifies TLS, disables redirects (never leaks headers across hosts), ignores
  HTTP(S)_PROXY env vars, enforces an explicit host allowlist, and caps response size + timeout.
- State files are written atomically (mkstemp + chmod 0600 + os.replace) inside a verified
  0700 directory (~/.config/hdk/state/<source>.json).
- Inventory approval check compares inventory.yaml SHA-256 against approved-hosts.json.
- Each source runs in its own isolated child process and receives only its own read-only token.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import datetime as dt  # noqa: E402
import hashlib  # noqa: E402
import http.client  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import ssl  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import time  # noqa: E402
import urllib.parse  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, ".."))

SOURCE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")
ENV_RE = re.compile(r"^[a-z0-9-]{1,40}$")
LINK_RE = re.compile(
    r"^https://(?![^/]*xn--)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63}){0,10}"
    r"(:[0-9]{1,5})?(/[A-Za-z0-9._~%!$&'()*+,;=:@/?#-]{0,400})?$",
    re.I,
)
TIME_RE = re.compile(
    r"^\d{4}-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(\.\d{1,9})?"
    r"(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$"
)  # same as herdr/mods/hdk-state/validate.js DATE: a bad `time` would make the widget reject the file
VALID_FILE_STATUS = ("ok", "warn", "error", "unknown", "auth_expired", "unreachable")
VALID_ITEM_STATUS = ("ok", "warn", "error", "unknown")

# Exactly matches schemas/state.schema.json forbidden characters + invisible formatting.
_FORBIDDEN_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f"
    r"\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0d\ufeff\uffa0\ud800-\udfff]"
)

_SECRET_SCRUB = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{12,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}"),
    re.compile(r"\bsntry[su]_[A-Za-z0-9_=+-]{12,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{12,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{12,}"),
    re.compile(r"(?i)\b(bearer|token|password|secret|api[_-]?key)\s*[:=]\s*[^\s\"']{6,}"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
)

MAX_HTTP_BYTES = 2 * 1024 * 1024
DEFAULT_HTTP_TIMEOUT = 15
FIRST_PARTY_SOURCES = ("hdk_system", "vps_sec", "ssh_host", "github_actions", "sentry")


class CollectorError(Exception):
    pass


class AuthExpiredError(CollectorError):
    pass


class UnreachableError(CollectorError):
    pass


def now_utc(now: dt.datetime | None = None) -> dt.datetime:
    return (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)


def iso_utc(now: dt.datetime | None = None) -> str:
    return now_utc(now).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean_text(raw: str, max_len: int) -> str:
    """Single-line plain text matching state.schema.json with secrets/emails scrubbed."""
    s = str(raw or "")
    # Replace control/newline characters with spaces, drop invisible/bidi characters.
    s = re.sub(r"[\r\n\t]+", " ", s)
    s = _FORBIDDEN_RE.sub("", s)
    # Also strip Unicode TAG block (U+E0000..U+E007F) and VS supplement.
    s = "".join(ch for ch in s if not (0xE0000 <= ord(ch) <= 0xE01EF))
    s = re.sub(r"\s+", " ", s).strip()
    for rx in _SECRET_SCRUB:
        s = rx.sub("[REDACTED]", s)
    return s[:max_len].strip()


def clean_id(raw: str, fallback: str = "item") -> str:
    s = re.sub(r"[^A-Za-z0-9_.:-]", "-", str(raw or ""))[:100].strip("-")
    return s if ID_RE.fullmatch(s) else fallback


def clean_link(raw: str | None, allowed_hosts: set[str] | None = None) -> str | None:
    if not raw or not isinstance(raw, str) or len(raw) > 500 or not LINK_RE.fullmatch(raw):
        return None
    if allowed_hosts is not None:
        host = (urllib.parse.urlsplit(raw).hostname or "").lower()
        if host not in allowed_hosts:
            return None
    return raw


def build_state(source: str, status: str, items: list[dict], *, message: str | None = None,
                stale_after_seconds: int = 300, now: dt.datetime | None = None) -> dict:
    """Build a schema-valid v1 state document with deduplicated IDs and summary counts."""
    if not SOURCE_RE.fullmatch(source):
        raise CollectorError(f"invalid source name: {source!r}")
    if status not in VALID_FILE_STATUS:
        raise CollectorError(f"invalid status: {status!r}")
    stale = max(30, min(86400, int(stale_after_seconds)))

    seen_ids: set[str] = set()
    clean_items: list[dict] = []
    counts = {"ok": 0, "warn": 0, "error": 0}
    for idx, it in enumerate(items[:200]):
        iid = clean_id(it.get("id"), f"item-{idx}")
        if iid in seen_ids:
            suffix = f"-{idx}"
            iid = (iid[: 100 - len(suffix)] + suffix)
        seen_ids.add(iid)

        istatus = it.get("status") if it.get("status") in VALID_ITEM_STATUS else "unknown"
        if istatus in counts:
            counts[istatus] += 1

        entry: dict = {
            "id": iid,
            "title": clean_text(it.get("title", iid), 200) or iid,
            "status": istatus,
        }
        env = it.get("env")
        if isinstance(env, str) and ENV_RE.fullmatch(env):
            entry["env"] = env
        if "value" in it and it["value"] is not None:
            val = it["value"]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and abs(val) <= 1e15:
                entry["value"] = val
            else:
                entry["value"] = clean_text(str(val), 60)
        if "unit" in it and it["unit"]:
            entry["unit"] = clean_text(str(it["unit"]), 20)
        if isinstance(it.get("time"), str) and TIME_RE.fullmatch(it["time"]):
            entry["time"] = it["time"]
        if "link" in it and it["link"]:
            lk = clean_link(it["link"])
            if lk:
                entry["link"] = lk
        clean_items.append(entry)

    doc: dict = {
        "schema_version": 1,
        "source": source,
        "generated_at": iso_utc(now),
        "stale_after_seconds": stale,
        "status": status,
        "summary": counts,
        "items": clean_items,
    }
    if message:
        cleaned_msg = clean_text(message, 300)
        if cleaned_msg:
            doc["message"] = cleaned_msg
    return doc


def ensure_state_dir(state_dir: str) -> None:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    st = os.lstat(state_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise CollectorError(f"state dir is not a plain folder: {state_dir}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise CollectorError(f"state dir owned by another user: {state_dir}")
    if st.st_mode & 0o077:
        raise CollectorError(f"state dir must be mode 0700: {state_dir}")


def write_state(state_dir: str, doc: dict) -> str:
    """Atomically write <state_dir>/<source>.json with mode 0600 (no symlink follow)."""
    ensure_state_dir(state_dir)
    source = doc.get("source", "")
    if not SOURCE_RE.fullmatch(source):
        raise CollectorError("invalid source in state document")
    dest = os.path.join(state_dir, f"{source}.json")
    if os.path.lexists(dest) and os.path.islink(dest):
        raise CollectorError(f"refusing to overwrite symlink: {dest}")
    raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if len(raw) > 1024 * 1024:
        raise CollectorError("state document exceeds 1 MiB limit")
    fd, tmp = tempfile.mkstemp(dir=state_dir, prefix=f".{source}-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return dest


def http_get_json(url: str, *, allowed_hosts: set[str], headers: dict[str, str] | None = None,
                  timeout: int = DEFAULT_HTTP_TIMEOUT, max_bytes: int = MAX_HTTP_BYTES,
                  _connect=None) -> object:
    """Strict HTTPS GET: allowlisted host, TLS verified, NO redirects, NO env proxy, size-capped."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https":
        raise CollectorError("only https:// URLs are allowed")
    host = (parts.hostname or "").lower()
    if host not in allowed_hosts:
        raise CollectorError(f"host not in allowlist: {host}")
    port = parts.port or 443
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    req_headers = {"Accept": "application/json", "User-Agent": "hdk-collector/1"}
    if headers:
        req_headers.update(headers)

    conn = _connect(host, port, timeout) if _connect else http.client.HTTPSConnection(
        host, port, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        conn.request("GET", path, headers=req_headers)
        resp = conn.getresponse()
        status = resp.status
        if 300 <= status < 400:
            raise CollectorError(f"HTTP redirect ({status}) refused by egress policy")
        if status in (401, 403):
            raise AuthExpiredError(f"HTTP {status} from {host}")
        if status < 200 or status >= 300:
            raise UnreachableError(f"HTTP {status} from {host}")
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise CollectorError("HTTP response exceeded size limit")
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise CollectorError("invalid JSON response")
    except (AuthExpiredError, UnreachableError, CollectorError):
        raise
    except (OSError, http.client.HTTPException, ssl.SSLError) as e:
        raise UnreachableError(f"request to {host} failed: {type(e).__name__}")
    finally:
        try:
            conn.close()
        except OSError:
            pass


def check_inventory_approval(config_dir: str, app_state_dir: str) -> dict:
    """Verify inventory.yaml matches the SHA-256 recorded by scripts/setup.sh (THREAT_MODEL TB1)."""
    inv_path = os.path.join(config_dir, "inventory.yaml")
    app_path = os.path.join(app_state_dir, "approved-hosts.json")
    if not os.path.isfile(inv_path) or os.path.islink(inv_path):
        raise CollectorError(f"inventory.yaml missing (run scripts/setup.sh): {inv_path}")
    if not os.path.isfile(app_path) or os.path.islink(app_path):
        raise CollectorError(f"approved-hosts.json missing (run scripts/setup.sh): {app_path}")
    with open(inv_path, "rb") as f:
        raw = f.read(1024 * 1024)
    got_sha = hashlib.sha256(raw).hexdigest()
    with open(app_path, encoding="utf-8") as f:
        approved = json.load(f)
    if approved.get("inventory_sha256") != got_sha:
        raise CollectorError("inventory.yaml changed since last approval; inspect it and re-run scripts/setup.sh")
    import yaml
    doc = yaml.safe_load(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise CollectorError("inventory.yaml is not a YAML mapping")
    return doc


def run_source_isolated(source: str, config_dir: str, app_state_dir: str, state_out_dir: str,
                        timeout: int = 60) -> tuple[bool, str]:
    """Run one first-party source in an isolated child process with a minimal environment."""
    if source not in FIRST_PARTY_SOURCES:
        raise CollectorError(f"unknown source: {source}")
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER", "TMPDIR", "LANG", "LC_ALL",
                                      "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME",
                                      "SSL_CERT_FILE", "SSL_CERT_DIR", "SSH_AUTH_SOCK")
           if k in os.environ}
    # The child runs with -E (PYTHON* ignored), so the package is found through cwd, which
    # `-m` puts first on sys.path. Without cwd this only worked when started from the repo root.
    cmd = [
        sys.executable, "-E", "-B", "-m", f"collector.sources.{source}",
        "--config-dir", config_dir,
        "--app-state-dir", app_state_dir,
        "--out-dir", state_out_dir,
    ]
    try:
        r = subprocess.run(cmd, env=env, cwd=REPO_ROOT, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as e:
        return False, f"{source}: failed ({type(e).__name__})"
    if r.returncode != 0:
        msg = (r.stderr or r.stdout).strip().splitlines()[-1:] or ["exit " + str(r.returncode)]
        return False, f"{source}: {clean_text(msg[0], 160)}"
    return True, f"{source}: ok"


def doctor(config_dir: str, app_state_dir: str, state_out_dir: str) -> list[str]:
    """Return a list of problems found in local hdk collector configuration and state."""
    problems: list[str] = []
    for label, d in (("config_dir", config_dir), ("app_state_dir", app_state_dir), ("state_out_dir", state_out_dir)):
        if not os.path.isdir(d) or os.path.islink(d):
            problems.append(f"{label} missing or symlink: {d}")
        elif os.lstat(d).st_mode & 0o077:
            problems.append(f"{label} permissions too wide (expected 0700): {d}")
    try:
        check_inventory_approval(config_dir, app_state_dir)
    except Exception as e:
        problems.append(str(e))
    if os.path.isdir(state_out_dir) and not os.path.islink(state_out_dir):
        now = now_utc()
        for fn in sorted(os.listdir(state_out_dir)):
            if not fn.endswith(".json"):
                continue
            p = os.path.join(state_out_dir, fn)
            try:
                with open(p, encoding="utf-8") as f:
                    doc = json.load(f)
                gen = dt.datetime.fromisoformat(doc["generated_at"].replace("Z", "+00:00"))
                age = (now - gen).total_seconds()
                stale = doc.get("stale_after_seconds", 300)
                if age > stale:
                    problems.append(f"state {fn} is stale ({int(age)}s > {stale}s)")
                elif age < -120:
                    problems.append(f"state {fn} has future timestamp")
            except Exception:
                problems.append(f"state {fn} is unreadable or invalid JSON")
    return problems


def main(argv: list[str]) -> int:
    cfg_default = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config"), "hdk")
    st_default = os.path.join(os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state"), "hdk")

    ap = argparse.ArgumentParser(description="hdk read-only collector core (S5).", allow_abbrev=False)
    ap.add_argument("--config-dir", default=cfg_default)
    ap.add_argument("--app-state-dir", default=st_default)
    ap.add_argument("--out-dir", help="state JSON output dir (default <config-dir>/state)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_once = sub.add_parser("run-once", help="run selected sources once in isolated processes")
    p_once.add_argument("--sources", default=",".join(FIRST_PARTY_SOURCES))

    p_loop = sub.add_parser("run", help="run sources periodically (e.g. under hc run --keep or launchd)")
    p_loop.add_argument("--sources", default=",".join(FIRST_PARTY_SOURCES))
    p_loop.add_argument("--interval", type=int, default=60)

    sub.add_parser("doctor", help="check directories, inventory approval, and state file freshness")

    a = ap.parse_args(argv)
    out_dir = a.out_dir or os.path.join(a.config_dir, "state")

    if a.cmd == "doctor":
        probs = doctor(a.config_dir, a.app_state_dir, out_dir)
        if probs:
            for pr in probs:
                print(f"doctor: ISSUE: {pr}", file=sys.stderr)
            return 1
        print("doctor: OK")
        return 0

    srcs = [s.strip() for s in a.sources.split(",") if s.strip()]
    try:
        check_inventory_approval(a.config_dir, a.app_state_dir)
    except CollectorError as e:
        print(f"collector: REFUSED: {e}", file=sys.stderr)
        # hdk_system reads no inventory hosts and makes no connection; run it so the panel
        # shows "inventory unapproved" instead of silently going stale.
        if "hdk_system" in srcs:
            ok, msg = run_source_isolated("hdk_system", a.config_dir, a.app_state_dir, out_dir)
            print(f"collector: {msg}", file=sys.stdout if ok else sys.stderr)
        return 1

    if a.cmd == "run-once":
        rc = 0
        for s in srcs:
            ok, msg = run_source_isolated(s, a.config_dir, a.app_state_dir, out_dir)
            print(f"collector: {msg}", file=sys.stdout if ok else sys.stderr)
            if not ok:
                rc = 1
        return rc

    if a.cmd == "run":
        interval = max(15, a.interval)
        while True:
            for s in srcs:
                ok, msg = run_source_isolated(s, a.config_dir, a.app_state_dir, out_dir)
                print(f"collector: {msg}", file=sys.stdout if ok else sys.stderr, flush=True)
            time.sleep(interval)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
