#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""hdk CLI: declarative widget management (S6.5), collector runner, and doctor."""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
import hashlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import stat  # noqa: E402
import tempfile  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, REPO_ROOT)

from collector import core as col  # noqa: E402

WIDGETS_FILE = "widgets.json"


class CliError(Exception):
    pass


def default_config_dir() -> str:
    return os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config"), "hdk")


def default_state_dir() -> str:
    return os.path.join(os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state"), "hdk")


def _load_widget_schema(repo_root: str) -> dict:
    with open(os.path.join(repo_root, "schemas", "widget.schema.json"), encoding="utf-8") as f:
        return json.load(f)


def _load_lock_skills(repo_root: str) -> dict[str, dict]:
    p = os.path.join(repo_root, "library.lock")
    if not os.path.isfile(p):
        return {}
    with open(p, encoding="utf-8") as f:
        doc = json.load(f)
    return {s["id"]: s for s in doc.get("skills", []) if isinstance(s, dict) and "id" in s}


def load_widgets(config_dir: str) -> dict:
    p = os.path.join(config_dir, WIDGETS_FILE)
    if not os.path.lexists(p):
        return {"version": 1, "widgets": {}}
    if os.path.islink(p) or not os.path.isfile(p):
        raise CliError(f"widgets file is not a regular file: {p}")
    with open(p, encoding="utf-8") as f:
        doc = json.load(f)
    if not (isinstance(doc, dict) and doc.get("version") == 1 and isinstance(doc.get("widgets"), dict)):
        raise CliError(f"widgets file is damaged: {p}")
    return doc


def save_widgets(config_dir: str, doc: dict) -> None:
    os.makedirs(config_dir, mode=0o700, exist_ok=True)
    p = os.path.join(config_dir, WIDGETS_FILE)
    fd, tmp = tempfile.mkstemp(dir=config_dir, prefix=".widgets-")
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


def widget_add(config_dir: str, widget_path: str, repo_root: str) -> dict:
    """Validate widget.yaml against widget.schema.json and library.lock, then register it."""
    import yaml
    from jsonschema import Draft202012Validator

    st = os.lstat(widget_path)
    if not stat.S_ISREG(st.st_mode) or st.st_size > 64 * 1024:
        raise CliError("widget file must be a regular file of at most 64 KiB")
    with open(widget_path, "rb") as f:
        raw = f.read(64 * 1024 + 1)
    try:
        spec = yaml.safe_load(raw.decode("utf-8"))
    except Exception as e:
        raise CliError(f"invalid YAML in widget file: {type(e).__name__}")
    schema = _load_widget_schema(repo_root)
    errors = list(Draft202012Validator(schema).iter_errors(spec))
    if errors:
        where = "/".join(str(x) for x in errors[0].path) or "(top)"
        raise CliError(f"widget does not match widget.schema.json at {where}")

    # THREAT_MODEL Action #20: intersect allowed_skills with library.lock, surface prod_write.
    lock_skills = _load_lock_skills(repo_root)
    allowed = spec.get("allowed_skills") or []
    prod_write_skills = []
    for sid in allowed:
        if sid not in lock_skills:
            raise CliError(f"allowed_skills references skill not in library.lock: {sid}")
        if (lock_skills[sid].get("review") or {}).get("prod_write"):
            prod_write_skills.append(sid)

    entry = {
        "id": spec["id"],
        "title": spec["title"],
        "kind": spec["kind"],
        "state": spec["state"],
        "on_click": spec.get("on_click", "none"),
        "allowed_skills": allowed,
        "prod_write_skills": prod_write_skills,
        "sha256": hashlib.sha256(raw).hexdigest(),
    }
    doc = load_widgets(config_dir)
    doc["widgets"][spec["id"]] = entry
    save_widgets(config_dir, doc)
    return entry


def widget_remove(config_dir: str, widget_id: str) -> None:
    doc = load_widgets(config_dir)
    if widget_id not in doc["widgets"]:
        raise CliError(f"widget not registered: {widget_id}")
    del doc["widgets"][widget_id]
    save_widgets(config_dir, doc)


def widget_list(config_dir: str) -> list[dict]:
    doc = load_widgets(config_dir)
    return [doc["widgets"][k] for k in sorted(doc["widgets"])]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hdk", description="DevOps Kit for Herdr CLI (S6.5).", allow_abbrev=False)
    ap.add_argument("--config-dir", default=default_config_dir())
    ap.add_argument("--state-dir", default=default_state_dir())
    ap.add_argument("--repo", default=REPO_ROOT)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_w = sub.add_parser("widget", help="manage declarative widgets")
    wsub = p_w.add_subparsers(dest="wcmd", required=True)
    p_wa = wsub.add_parser("add", help="validate and add a widget.yaml")
    p_wa.add_argument("path")
    p_wr = wsub.add_parser("remove", help="remove a registered widget by id")
    p_wr.add_argument("id")
    wsub.add_parser("list", help="list registered widgets")

    sub.add_parser("doctor", help="run collector and config health checks")

    p_col = sub.add_parser("collector", help="run collector once")
    p_col.add_argument("--sources", default=",".join(col.FIRST_PARTY_SOURCES))

    a = ap.parse_args(argv)
    try:
        if a.cmd == "widget":
            if a.wcmd == "add":
                e = widget_add(a.config_dir, a.path, a.repo)
                pw = f" [PROD_WRITE: {', '.join(e['prod_write_skills'])}]" if e["prod_write_skills"] else ""
                print(f"hdk: added widget {e['id']} ({e['kind']} -> {e['state']}){pw}")
                return 0
            if a.wcmd == "remove":
                widget_remove(a.config_dir, a.id)
                print(f"hdk: removed widget {a.id}")
                return 0
            if a.wcmd == "list":
                items = widget_list(a.config_dir)
                if not items:
                    print("hdk: no widgets registered")
                    return 0
                for e in items:
                    print(f"{e['id']}  kind={e['kind']}  state={e['state']}  on_click={e['on_click']}  sha256={e['sha256'][:12]}")
                return 0
        if a.cmd == "doctor":
            return col.main(["--config-dir", a.config_dir, "--app-state-dir", a.state_dir, "doctor"])
        if a.cmd == "collector":
            return col.main(["--config-dir", a.config_dir, "--app-state-dir", a.state_dir,
                             "run-once", "--sources", a.sources])
    except (CliError, OSError) as e:
        print(f"hdk: REFUSED: {e}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
