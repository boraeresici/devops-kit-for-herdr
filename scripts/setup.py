#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Initialise ~/.config/hdk/ inventory, secret backend choice, and approved-hosts state (S4.2).

Security properties (THREAT_MODEL TB1/TB2):
- Creates ~/.config/hdk/ (0700), ~/.config/hdk/state/ (0700), and ~/.local/state/hdk/ (0700).
- Refuses symlinks and group/world-accessible directories.
- Checks inventory.yaml for obvious plaintext secret patterns and refuses if any are found.
- Records the SHA-256 of inventory.yaml in ~/.local/state/hdk/approved-hosts.json (0600) so
  collector startup can detect unapproved edits to inventory hosts (TB1).
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import datetime as dt  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import shutil  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
VALID_PROFILES = ("core", "observability-lite", "observability-full", "cloudflare", "coolify", "terraform", "kubernetes")
VALID_BACKENDS = ("keychain",)  # sops and 1password arrive in S10

# Common secret token prefixes that must NEVER appear in inventory.yaml.
SECRET_PATTERNS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bsntry[su]_[A-Za-z0-9_=+-]{20,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}"),
)


class SetupError(Exception):
    pass


def default_config_dir() -> str:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.path.join(base, "hdk")


def default_state_dir() -> str:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "hdk")


def _ensure_private_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SetupError(f"not a plain directory: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise SetupError(f"directory owned by another user: {path}")
    if st.st_mode & 0o077:
        os.chmod(path, 0o700)


def _write_private_json(path: str, data: dict) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".hdk-tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def check_no_secrets(text: str, where: str) -> None:
    for rx in SECRET_PATTERNS:
        if rx.search(text):
            raise SetupError(f"possible plaintext secret detected in {where}; store tokens with scripts/secrets instead")


def setup(config_dir: str, state_dir: str, repo_root: str, *, backend: str = "keychain",
          profiles: list[str] | None = None, force: bool = False) -> dict:
    if backend not in VALID_BACKENDS:
        raise SetupError(f"unsupported backend '{backend}' in MVP (available: {', '.join(VALID_BACKENDS)}; sops/1password planned in S10)")
    profs = profiles or ["core"]
    bad = [p for p in profs if p not in VALID_PROFILES]
    if bad:
        raise SetupError(f"unknown profile: {bad[0]} (valid: {', '.join(VALID_PROFILES)})")

    _ensure_private_dir(config_dir)
    _ensure_private_dir(os.path.join(config_dir, "state"))
    _ensure_private_dir(state_dir)

    inv_path = os.path.join(config_dir, "inventory.yaml")
    template = os.path.join(repo_root, "templates", "inventory.example.yaml")
    if not os.path.isfile(template):
        raise SetupError(f"inventory template missing: {template}")

    created_inventory = False
    if force or not os.path.lexists(inv_path):
        shutil.copyfile(template, inv_path)
        os.chmod(inv_path, 0o600)
        created_inventory = True
    else:
        st = os.lstat(inv_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SetupError(f"inventory.yaml is not a regular file: {inv_path}")
        if st.st_mode & 0o077:
            os.chmod(inv_path, 0o600)

    with open(inv_path, "rb") as f:
        inv_bytes = f.read(1024 * 1024)
    try:
        inv_text = inv_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise SetupError(f"inventory.yaml is not valid UTF-8: {inv_path}")
    check_no_secrets(inv_text, inv_path)

    inv_sha = hashlib.sha256(inv_bytes).hexdigest()
    now_s = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    cfg = {"version": 1, "secret_backend": backend, "profiles": sorted(set(profs)), "updated_at": now_s}
    _write_private_json(os.path.join(config_dir, "config.json"), cfg)

    approval = {"version": 1, "inventory_path": os.path.abspath(inv_path),
                "inventory_sha256": inv_sha, "approved_at": now_s}
    _write_private_json(os.path.join(state_dir, "approved-hosts.json"), approval)

    return {
        "config_dir": config_dir,
        "state_dir": state_dir,
        "inventory_path": inv_path,
        "created_inventory": created_inventory,
        "inventory_sha256": inv_sha,
        "secret_backend": backend,
        "profiles": cfg["profiles"],
    }


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Initialise hdk config, inventory, and secret backend (S4.2).",
                                 allow_abbrev=False)
    ap.add_argument("--config-dir", default=default_config_dir())
    ap.add_argument("--state-dir", default=default_state_dir())
    ap.add_argument("--repo", default=os.path.abspath(os.path.join(HERE, "..")))
    ap.add_argument("--backend", default="keychain", help="secret backend (MVP: keychain)")
    ap.add_argument("--profiles", default="core", help="comma-separated profiles (default: core)")
    ap.add_argument("--force", action="store_true", help="overwrite existing inventory.yaml from template")
    a = ap.parse_args(argv)
    profs = [p.strip() for p in a.profiles.split(",") if p.strip()]
    try:
        r = setup(a.config_dir, a.state_dir, a.repo, backend=a.backend, profiles=profs, force=a.force)
    except (SetupError, OSError) as e:
        print(f"setup: REFUSED: {e}", file=sys.stderr)
        return 1
    action = "created" if r["created_inventory"] else "kept"
    print(f"setup: OK ({action} {r['inventory_path']}, backend={r['secret_backend']}, profiles={','.join(r['profiles'])})")
    print(f"setup: approved inventory sha256 {r['inventory_sha256'][:16]}...")
    print("setup: next: edit inventory.yaml (no secrets!), store tokens with `scripts/secrets set`, then re-run setup to approve changes")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
