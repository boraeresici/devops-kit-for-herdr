# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""CI helper for the scan-llm workflow (S2.5): scan or decide every skill of one fetch.

    python3 scripts/ci/scan_fetched.py <out-dir> pack <file.tar>       (fetch job)
    python3 scripts/ci/scan_fetched.py <out-dir> unpack <file.tar>     (scan job)
    python3 scripts/ci/scan_fetched.py <out-dir> scan
    python3 scripts/ci/scan_fetched.py <out-dir> decide --source-id ID

pack/unpack carry the fetch output between jobs as a tar file, so file modes and hidden
files survive (the content hash covers both). unpack accepts only regular files and
folders with safe names, within size limits; links and devices are refused.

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
import stat
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
ID = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
SHA = re.compile(r"[0-9a-f]{40}")
PATH = re.compile(r"(?!\.)[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,99}(/(?!\.)[A-Za-z0-9_@][A-Za-z0-9_.@-]{0,99}){0,9}")


MAX_MEMBERS = 20000
MAX_TOTAL = 300 * 1024 * 1024
MAX_SKILLS = 20


class Fail(Exception):
    pass


def pack(out: str, tar_path: str) -> None:
    with tarfile.open(tar_path, "w") as tf:
        for name in ("fetch.json", "q"):
            tf.add(os.path.join(out, name), arcname=name, recursive=True)


def unpack(out: str, tar_path: str) -> None:
    if os.path.exists(os.path.join(out, "q")) or os.path.exists(os.path.join(out, "fetch.json")):
        raise Fail("output folder is not empty")
    total, count = 0, 0
    try:
        with tarfile.open(tar_path, "r:") as tf:
            members = []
            for m in tf:
                count += 1
                total += m.size
                if count > MAX_MEMBERS or total > MAX_TOTAL:
                    raise Fail("archive too large")
                parts = m.name.split("/")
                if not (m.isfile() or m.isdir()) or m.name.startswith("/") or ".." in parts or "" in parts[1:-1]:
                    raise Fail("archive holds a link, device or unsafe name")
                if parts[0] not in ("fetch.json", "q") or (parts[0] == "fetch.json" and len(parts) > 1):
                    raise Fail("archive holds an unexpected entry")
                members.append(m)
            os.makedirs(out, mode=0o700, exist_ok=True)
            tf.extractall(out, members=members, filter="data")
    except (tarfile.TarError, OSError) as e:
        raise Fail(f"cannot unpack archive ({type(e).__name__})") from None


def _no_links(root: str) -> None:
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            st = os.lstat(os.path.join(dp, n))
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise Fail("quarantine holds a link or special file")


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
    if len(rep["content_hash"]) > MAX_SKILLS:
        raise Fail(f"more than {MAX_SKILLS} skills in one fetch")
    qroot = os.path.join(out, "q")
    for p in (out, qroot, os.path.join(qroot, rep["id"]), os.path.join(qroot, rep["id"], rep["commit"])):
        if os.path.islink(p):
            raise Fail("quarantine path is a link")
    _no_links(qroot)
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


SEALED = re.compile(r"(fetch|scan-[0-9]{1,2}|decision-[0-9]{1,2})\.json")


def seal(out: str, dest: str, age: str, recipients: str) -> None:
    """Encrypt fetch.json, scan-N.json and decision-N.json to the maintainer's age key.

    These hold validated fields only (rule ids, files, lines, hashes; no text from the skill),
    but finding details help an attacker tune an evasion, so they leave CI only encrypted.
    The maintainer decrypts them locally to run promote.py."""
    names = sorted(n for n in os.listdir(out) if SEALED.fullmatch(n) and os.path.isfile(os.path.join(out, n))
                   and not os.path.islink(os.path.join(out, n)))
    if "fetch.json" not in names or not any(n.startswith("decision-") for n in names):
        raise Fail("seal: nothing to seal (run fetch, scan and decide first)")
    with tempfile.TemporaryDirectory() as tmp:
        plain = os.path.join(tmp, "results.tar")
        with tarfile.open(plain, "w", format=tarfile.PAX_FORMAT) as tf:
            for n in names:
                info = tf.gettarinfo(os.path.join(out, n), arcname=n)
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mode = 0o644
                with open(os.path.join(out, n), "rb") as f:
                    tf.addfile(info, f)
        r = subprocess.run([age, "--encrypt", "-R", recipients, "-o", dest, plain],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise Fail("seal: age failed: " + (r.stderr.strip().splitlines() or ["?"])[-1][:200])


def llm_diagnostics(scan_out: str) -> str:
    """One public line per skill: stage completeness and LLM request counts. Counts, HTTP
    statuses and fixed error-type names only, no finding or skill text."""
    try:
        with open(scan_out, encoding="utf-8") as f:
            stages = json.load(f).get("stages", {})
    except (OSError, ValueError, AttributeError):
        return "no scan result"
    parts = []
    for n in ("skillspector", "skillshare", "llm"):
        st = stages.get(n) or {}
        why = st.get("incomplete_reason")
        why = f"({why})" if isinstance(why, str) and re.fullmatch(r"[a-z_=:,/0-9]{1,300}", why) else ""
        parts.append(f"{n}={'complete' if st.get('complete') is True else 'incomplete' + why}")
    req = (stages.get("llm") or {}).get("llm_requests")
    if isinstance(req, dict):
        safe = lambda d: {str(k)[:40]: v for k, v in d.items() if isinstance(v, int)} if isinstance(d, dict) else {}
        parts.append(f"llm sent={req.get('sent')} ok_2xx={req.get('succeeded')} refused={req.get('refused')} "
                     f"statuses={safe(req.get('statuses'))} error_types={safe(req.get('error_types'))} "
                     f"refusals={safe(req.get('refusals'))} unexpected_fields={req.get('unexpected_fields', [])[:20]}")
    return " ".join(parts)


def declared_prod_write(sources: str, source_id: str) -> str:
    """"false" only if sources.yaml says prod_write: false for this source; anything else
    (missing field, missing file, unreadable) counts as production write (RT1-02)."""
    try:
        import yaml
        with open(sources, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        entry = [s for s in doc["sources"] if s.get("id") == source_id]
        return "false" if len(entry) == 1 and entry[0].get("prod_write") is False else "true"
    except Exception:
        return "true"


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
    ap.add_argument("mode", choices=("pack", "unpack", "scan", "decide", "seal"))
    ap.add_argument("--age", help="seal: age binary")
    ap.add_argument("--recipients", default=os.path.join(SCRIPTS, "ci", "maintainer.age.recipients"))
    ap.add_argument("tarball", nargs="?")
    ap.add_argument("--source-id")
    ap.add_argument("--sources", default=os.path.join(SCRIPTS, "..", "sources.yaml"))
    a = ap.parse_args(argv)
    try:
        if a.mode in ("pack", "unpack"):
            if not a.tarball:
                raise Fail("tar file path required")
            (pack if a.mode == "pack" else unpack)(a.out, a.tarball)
            print(f"scan-fetched: {a.mode} done")
            return 0
        if a.mode == "seal":
            if not (a.tarball and a.age):
                raise Fail("seal needs an output path and --age")
            seal(a.out, a.tarball, a.age, a.recipients)
            print("scan-fetched: seal done")
            return 0
        items = skills(a.out)
        for i, path, skill in items:
            scan_out = os.path.join(a.out, f"scan-{i}.json")
            if a.mode == "scan":
                run([os.path.join(SCRIPTS, "scan.py"), skill, "--no-cache", "--out", scan_out])
                line = f"scan-fetched: skill {i} ({path}): {llm_diagnostics(scan_out)}"
                print(line)
                summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
                if summary_file:  # also on the run page, next to the public summary
                    with open(summary_file, "a", encoding="utf-8") as f:
                        f.write(f"`{line.replace('`', '')}`\n\n")
            else:
                if not (a.source_id and ID.fullmatch(a.source_id)):
                    raise Fail("--source-id required")
                run([os.path.join(SCRIPTS, "decide.py"), scan_out, os.path.join(a.out, "fetch.json"),
                     "--source-id", a.source_id, "--path", path, "--skill-dir", skill,
                     "--prod-write", declared_prod_write(a.sources, a.source_id),
                     "--out", os.path.join(a.out, f"decision-{i}.json")])
        print(f"scan-fetched: {a.mode} done for {len(items)} skill(s)")
    except Fail as e:
        print(f"scan-fetched: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
