# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""CI helper for the scan-llm workflow (S2.5): scan or decide every skill of one fetch.

    python3 scripts/ci/scan_fetched.py <out-dir> scan
    python3 scripts/ci/scan_fetched.py <out-dir> decide --source-id ID

<out-dir> holds fetch.json and q/ from quarantine_fetch.py (downloaded from the secret-free
fetch job). Paths are rebuilt from validated fields of fetch.json, never taken from its
absolute "dest". Every result goes to a file in <out-dir> (scan-N.json, decision-N.json);
nothing detailed is printed, because CI logs are public. The scan step is the only one
that runs with the LLM key; decide runs without it.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ID = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
SHA = re.compile(r"[0-9a-f]{40}")
PATH = re.compile(r"(?!\.)[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,99}(/(?!\.)[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,99}){0,9}")


class Fail(Exception):
    pass


def skills(out: str) -> list[tuple[int, str, str]]:
    """(index, upstream path, local skill folder) for every path of the fetch report."""
    try:
        with open(os.path.join(out, "fetch.json"), encoding="utf-8") as f:
            rep = json.load(f)
    except (OSError, ValueError):
        raise Fail("fetch.json missing or invalid") from None
    if not (isinstance(rep, dict) and isinstance(rep.get("id"), str) and ID.fullmatch(rep["id"])
            and isinstance(rep.get("commit"), str) and SHA.fullmatch(rep["commit"])
            and isinstance(rep.get("content_hash"), dict) and rep["content_hash"]):
        raise Fail("fetch.json has unexpected content")
    base = os.path.realpath(os.path.join(out, "q", rep["id"], rep["commit"]))
    result = []
    for i, path in enumerate(sorted(rep["content_hash"])):
        if not (isinstance(path, str) and PATH.fullmatch(path) and ".." not in path.split("/")):
            raise Fail("fetch.json lists an invalid path")
        skill = os.path.realpath(os.path.join(base, *path.split("/")))
        if os.path.commonpath([skill, base]) != base or not os.path.isdir(skill):
            raise Fail("skill folder missing in the downloaded quarantine")
        result.append((i, path, skill))
    return result


def run(argv: list[str]) -> None:
    r = subprocess.run([sys.executable, *argv], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    if r.returncode != 0:
        # The child already printed a sanitized one-line error; pass on its last line only.
        last = r.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["failed"]
        raise Fail(re.sub(r"[^\x20-\x7e]", "?", last[0])[:200])


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("mode", choices=("scan", "decide"))
    ap.add_argument("--source-id")
    a = ap.parse_args(argv)
    try:
        items = skills(a.out)
        for i, path, skill in items:
            scan_out = os.path.join(a.out, f"scan-{i}.json")
            if a.mode == "scan":
                run([os.path.join(SCRIPTS, "scan.py"), skill, "--no-cache", "--out", scan_out])
            else:
                if not (a.source_id and ID.fullmatch(a.source_id)):
                    raise Fail("--source-id required")
                run([os.path.join(SCRIPTS, "decide.py"), scan_out, os.path.join(a.out, "fetch.json"),
                     "--source-id", a.source_id, "--path", path, "--skill-dir", skill,
                     "--out", os.path.join(a.out, f"decision-{i}.json")])
        print(f"scan-fetched: {a.mode} done for {len(items)} skill(s)")
    except Fail as e:
        print(f"scan-fetched: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
