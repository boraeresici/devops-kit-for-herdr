#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""OS keychain secret wrapper for hdk collector and MCP servers (S4.1).

Security properties (DECISIONS D7, THREAT_MODEL TB1/TB4 #16):
- Secrets live only in the OS keychain (macOS Keychain via `security`, Linux Secret Service
  via `secret-tool`); never written to config files or passed on command lines.
- Every secret is bound to `(source, host, name)` so changing a host in inventory.yaml cannot
  redirect a token to another server.
- MVP enforces read-only scope (`ro`) and a maximum 90-day expiry (D7), tracked in
  ~/.local/state/hdk/secrets-meta.json (0600, contains metadata only — never secret values).
- `exec` injects only the requested environment variables into the child process and provides
  a `redact()` helper for scrubbing secret values from logs.

Limitation (THREAT_MODEL §3.4): on a single-user desktop, another process running as the same
OS user can also query the unlocked keychain. The primary boundary is token scope (read-only,
single-source, short-lived).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import datetime as dt  # noqa: E402
import getpass  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import platform  # noqa: E402
import re  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

SOURCE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{1,40}")
HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
NAME_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")
ENV_RE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
MAX_EXPIRY_DAYS = 90  # DECISIONS D7
ALLOWED_SCOPES_MVP = ("ro",)
META_FILE = "secrets-meta.json"


class SecretError(Exception):
    pass


def _safe(text: str, limit: int = 160) -> str:
    return "".join(c if " " <= c <= "~" else "?" for c in str(text))[:limit]


def validate_key(source: str, host: str, name: str) -> tuple[str, str, str]:
    host_l = (host or "").strip().lower()
    if not (isinstance(source, str) and SOURCE_RE.fullmatch(source)):
        raise SecretError("invalid source name")
    if not (host_l and len(host_l) <= 253 and HOST_RE.fullmatch(host_l)):
        raise SecretError("invalid host name (hostname only, no scheme or path)")
    if not (isinstance(name, str) and NAME_RE.fullmatch(name)):
        raise SecretError("invalid secret name")
    return source, host_l, name


def service_id(source: str, host: str) -> str:
    return f"hdk:{source}:{host}"


def meta_key(source: str, host: str, name: str) -> str:
    return f"{source}:{host}:{name}"


def redact(text: str, secrets: list[str] | tuple[str, ...]) -> str:
    """Replace any non-trivial secret value (>= 6 chars) in text with [REDACTED]."""
    out = str(text)
    for s in sorted({x for x in secrets if isinstance(x, str) and len(x) >= 6}, key=len, reverse=True):
        out = out.replace(s, "[REDACTED]")
    return out


# --- Backends ---------------------------------------------------------------------------------

class Backend:
    name = "abstract"

    def set(self, source: str, host: str, name: str, value: str) -> None:
        raise NotImplementedError

    def get(self, source: str, host: str, name: str) -> str:
        raise NotImplementedError

    def delete(self, source: str, host: str, name: str) -> None:
        raise NotImplementedError


class MacOSKeychainBackend(Backend):
    name = "macos-keychain"

    def set(self, source: str, host: str, name: str, value: str) -> None:
        svc = service_id(source, host)
        # Pass the secret via `security -i` stdin so it never appears in process argv (`ps`).
        # Delete any existing entry first, then add.
        subprocess.run(["security", "delete-generic-password", "-s", svc, "-a", name],
                       capture_output=True, text=True, timeout=30)
        # Hex-encode to avoid quoting/newline issues in `security -i`.
        hex_val = value.encode("utf-8").hex()
        cmd = f'add-generic-password -s "{svc}" -a "{name}" -X "{hex_val}" -U\n'
        r = subprocess.run(["security", "-i"], input=cmd, capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise SecretError(f"macOS Keychain store failed: {_safe(r.stderr or r.stdout)}")

    def get(self, source: str, host: str, name: str) -> str:
        svc = service_id(source, host)
        r = subprocess.run(["security", "find-generic-password", "-s", svc, "-a", name, "-w"],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise SecretError(f"secret not found in macOS Keychain: {meta_key(source, host, name)}")
        raw = r.stdout.rstrip("\r\n")
        # `security -w` prints the password as-is when it is printable ASCII and as hex only
        # when it is not. So hex output that decodes to printable ASCII is not an encoding: it is
        # a secret that happens to be a hex string (many API tokens are) and is returned unchanged.
        if re.fullmatch(r"[0-9a-fA-F]+", raw) and len(raw) % 2 == 0:
            try:
                decoded = bytes.fromhex(raw).decode("utf-8")
            except ValueError:
                return raw
            if not all(" " <= c <= "~" for c in decoded):
                return decoded
        return raw

    def delete(self, source: str, host: str, name: str) -> None:
        svc = service_id(source, host)
        r = subprocess.run(["security", "delete-generic-password", "-s", svc, "-a", name],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            raise SecretError(f"secret not found in macOS Keychain: {meta_key(source, host, name)}")


class LinuxLibsecretBackend(Backend):
    name = "linux-libsecret"

    def _check(self) -> None:
        from shutil import which
        if not which("secret-tool"):
            raise SecretError("secret-tool (libsecret) not found; install libsecret-tools or use a supported Secret Service")

    def set(self, source: str, host: str, name: str, value: str) -> None:
        self._check()
        label = f"hdk {source} ({host}) {name}"
        r = subprocess.run(
            ["secret-tool", "store", "--label", label, "application", "hdk",
             "source", source, "host", host, "name", name],
            input=value, capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            raise SecretError(f"libsecret store failed (is Secret Service unlocked?): {_safe(r.stderr)}")

    def get(self, source: str, host: str, name: str) -> str:
        self._check()
        r = subprocess.run(
            ["secret-tool", "lookup", "application", "hdk",
             "source", source, "host", host, "name", name],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0 or not r.stdout:
            raise SecretError(f"secret not found in libsecret: {meta_key(source, host, name)}")
        return r.stdout.rstrip("\r\n")

    def delete(self, source: str, host: str, name: str) -> None:
        self._check()
        r = subprocess.run(
            ["secret-tool", "clear", "application", "hdk",
             "source", source, "host", host, "name", name],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode != 0:
            raise SecretError(f"libsecret delete failed: {_safe(r.stderr)}")


class MemoryBackend(Backend):
    """In-memory backend for unit tests only."""
    name = "memory"

    def __init__(self) -> None:
        self._store: dict[tuple[str, str, str], str] = {}

    def set(self, source: str, host: str, name: str, value: str) -> None:
        self._store[(source, host, name)] = value

    def get(self, source: str, host: str, name: str) -> str:
        key = (source, host, name)
        if key not in self._store:
            raise SecretError(f"secret not found: {meta_key(source, host, name)}")
        return self._store[key]

    def delete(self, source: str, host: str, name: str) -> None:
        key = (source, host, name)
        if key not in self._store:
            raise SecretError(f"secret not found: {meta_key(source, host, name)}")
        del self._store[key]


def default_backend() -> Backend:
    sys_name = platform.system()
    if sys_name == "Darwin":
        return MacOSKeychainBackend()
    if sys_name == "Linux":
        return LinuxLibsecretBackend()
    raise SecretError(f"unsupported OS for keychain backend: {sys_name}")


# --- Metadata store (no secret values) --------------------------------------------------------

def default_state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "hdk")


def _ensure_state_dir(state_dir: str) -> None:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    st = os.lstat(state_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SecretError(f"state folder is not a plain folder: {state_dir}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SecretError(f"state folder is owned by another user: {state_dir}")
    if st.st_mode & 0o077:
        raise SecretError(f"state folder must be mode 0700: {state_dir}")


def load_meta(state_dir: str) -> dict:
    _ensure_state_dir(state_dir)
    p = os.path.join(state_dir, META_FILE)
    if not os.path.lexists(p):
        return {"version": 1, "entries": {}}
    if os.path.islink(p) or not os.path.isfile(p):
        raise SecretError(f"metadata file is not a regular file: {p}")
    try:
        with open(p, encoding="utf-8") as f:
            doc = json.load(f)
        if not (isinstance(doc, dict) and doc.get("version") == 1 and isinstance(doc.get("entries"), dict)):
            raise ValueError
        return doc
    except (OSError, ValueError):
        raise SecretError(f"metadata file is damaged: {p}")


def save_meta(state_dir: str, doc: dict) -> None:
    _ensure_state_dir(state_dir)
    p = os.path.join(state_dir, META_FILE)
    fd, tmp = tempfile.mkstemp(dir=state_dir, prefix=".secrets-meta-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _now(now: dt.datetime | None = None) -> dt.datetime:
    return (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)


def _parse_iso(s: str) -> dt.datetime:
    try:
        t = dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        raise SecretError("invalid timestamp in secrets metadata")
    if t.tzinfo is None:
        raise SecretError("timestamp in secrets metadata has no timezone")
    return t.astimezone(dt.timezone.utc)


# --- High-level operations --------------------------------------------------------------------

def set_secret(backend: Backend, state_dir: str, source: str, host: str, name: str, value: str,
               *, scope: str = "ro", expires_days: int = MAX_EXPIRY_DAYS, now: dt.datetime | None = None) -> dict:
    source, host, name = validate_key(source, host, name)
    if scope not in ALLOWED_SCOPES_MVP:
        raise SecretError(f"scope '{_safe(scope)}' is not allowed in MVP (read-only 'ro' only, DECISIONS D7)")
    if not isinstance(expires_days, int) or not (1 <= expires_days <= MAX_EXPIRY_DAYS):
        raise SecretError(f"expires_days must be between 1 and {MAX_EXPIRY_DAYS} (DECISIONS D7)")
    if not isinstance(value, str) or not value.strip() or "\n" in value or "\r" in value or "\x00" in value:
        raise SecretError("secret value must be a non-empty single-line string")
    t = _now(now)
    exp = t + dt.timedelta(days=expires_days)
    backend.set(source, host, name, value)
    doc = load_meta(state_dir)
    entry = {
        "source": source,
        "host": host,
        "name": name,
        "scope": scope,
        "backend": backend.name,
        "created_at": t.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    doc["entries"][meta_key(source, host, name)] = entry
    save_meta(state_dir, doc)
    return entry


def get_secret(backend: Backend, state_dir: str, source: str, host: str, name: str,
               *, now: dt.datetime | None = None) -> str:
    source, host, name = validate_key(source, host, name)
    doc = load_meta(state_dir)
    k = meta_key(source, host, name)
    entry = doc["entries"].get(k)
    if not isinstance(entry, dict):
        raise SecretError(f"secret not registered in hdk metadata (host mismatch or unset): {k}")
    if entry.get("scope") not in ALLOWED_SCOPES_MVP:
        raise SecretError(f"secret scope is not allowed in MVP: {k}")
    exp = _parse_iso(str(entry.get("expires_at", "")))
    if _now(now) >= exp:
        raise SecretError(f"secret expired at {entry['expires_at']} (rotate and re-store): {k}")
    return backend.get(source, host, name)


def delete_secret(backend: Backend, state_dir: str, source: str, host: str, name: str) -> None:
    source, host, name = validate_key(source, host, name)
    try:
        backend.delete(source, host, name)
    finally:
        doc = load_meta(state_dir)
        doc["entries"].pop(meta_key(source, host, name), None)
        save_meta(state_dir, doc)


def list_secrets(state_dir: str, *, now: dt.datetime | None = None) -> list[dict]:
    doc = load_meta(state_dir)
    t = _now(now)
    out = []
    for k in sorted(doc["entries"]):
        e = dict(doc["entries"][k])
        try:
            exp = _parse_iso(str(e.get("expires_at", "")))
            e["expired"] = t >= exp
            e["days_left"] = max(0, (exp - t).days)
        except SecretError:
            e["expired"] = True
            e["days_left"] = 0
        out.append(e)
    return out


def exec_with_secrets(backend: Backend, state_dir: str, source: str, host: str,
                      env_map: list[str], cmd: list[str], *, now: dt.datetime | None = None) -> int:
    source, host, _ = validate_key(source, host, "check")
    if not cmd:
        raise SecretError("command is required after --")
    if not env_map:
        raise SecretError("at least one --env VAR=name mapping is required")
    injected: dict[str, str] = {}
    for item in env_map:
        if "=" not in item:
            raise SecretError(f"invalid --env mapping (expected VAR=name): {_safe(item)}")
        var, name = item.split("=", 1)
        if not ENV_RE.fullmatch(var):
            raise SecretError(f"invalid environment variable name: {_safe(var)}")
        injected[var] = get_secret(backend, state_dir, source, host, name, now=now)
    env = dict(os.environ)
    env.update(injected)
    try:
        r = subprocess.run(cmd, env=env)
        return r.returncode
    except OSError as e:
        raise SecretError(f"command could not run: {_safe(type(e).__name__)}")


def main(argv: list[str], *, backend: Backend | None = None) -> int:
    ap = argparse.ArgumentParser(description="hdk OS keychain secret wrapper (S4.1).", allow_abbrev=False)
    ap.add_argument("--state-dir", default=default_state_dir())
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_set = sub.add_parser("set", help="store a read-only secret (reads value from stdin/prompt)")
    p_set.add_argument("--source", required=True)
    p_set.add_argument("--host", required=True)
    p_set.add_argument("--name", required=True)
    p_set.add_argument("--scope", default="ro", choices=["ro", "rw"])
    p_set.add_argument("--expires-days", type=int, default=MAX_EXPIRY_DAYS)
    p_set.add_argument("--stdin", action="store_true", help="read secret from stdin instead of interactive prompt")

    p_del = sub.add_parser("delete", help="remove a secret from keychain and metadata")
    p_del.add_argument("--source", required=True)
    p_del.add_argument("--host", required=True)
    p_del.add_argument("--name", required=True)

    sub.add_parser("list", help="list registered secret metadata (never prints secret values)")

    p_ex = sub.add_parser("exec", help="run a command with scoped secrets injected into its environment")
    p_ex.add_argument("--source", required=True)
    p_ex.add_argument("--host", required=True)
    p_ex.add_argument("--env", action="append", default=[], help="VAR=secret_name (repeatable)")
    p_ex.add_argument("command", nargs=argparse.REMAINDER)

    a = ap.parse_args(argv)
    try:
        if a.cmd == "list":
            entries = list_secrets(a.state_dir)
            if not entries:
                print("secrets: no secrets registered")
                return 0
            for e in entries:
                status = "EXPIRED" if e["expired"] else f"{e['days_left']}d left"
                print(f"{e['source']}  {e['host']}  {e['name']}  scope={e['scope']}  {status}  expires={e['expires_at']}")
            return 0
        b = backend or default_backend()
        if a.cmd == "set":
            val = sys.stdin.readline().rstrip("\r\n") if a.stdin else getpass.getpass(f"Secret for {a.source}/{a.host}/{a.name}: ")
            entry = set_secret(b, a.state_dir, a.source, a.host, a.name, val, scope=a.scope, expires_days=a.expires_days)
            print(f"secrets: stored {entry['source']}:{entry['host']}:{entry['name']} (scope={entry['scope']}, expires={entry['expires_at']})")
            return 0
        if a.cmd == "delete":
            delete_secret(b, a.state_dir, a.source, a.host, a.name)
            print(f"secrets: deleted {a.source}:{a.host}:{a.name}")
            return 0
        if a.cmd == "exec":
            cmd = list(a.command)
            if cmd and cmd[0] == "--":
                cmd = cmd[1:]
            return exec_with_secrets(b, a.state_dir, a.source, a.host, a.env, cmd)
    except SecretError as e:
        print(f"secrets: REFUSED: {e}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
