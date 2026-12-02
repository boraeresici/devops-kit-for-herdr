# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Static SkillSpector scan of one quarantined skill, in a jail (S2.2).

    python3 scripts/scan_static.py <skill-dir> [--out summary.json] [--skillspector PATH]

Threat: the skill is hostile and may exploit a parser bug in the scanner. The scanner
must then be unable to reach anything:
- Linux only for now. The pinned SkillSpector (scripts/pins.json, --no-llm) runs under
  `unshare --user --map-root-user --net --mount --pid --ipc --uts --fork --kill-child`
  and scripts/lib/scan_jail.sh: a fresh root with read-only system folders, the tool
  read-only, the skill read-only at /skill, and only /work writable. No home folder,
  no /run or /tmp of the host, so no secrets and no host UNIX sockets (docker,
  ssh-agent, D-Bus). The network namespace has only "lo"; all processes die with it.
- macOS is refused until a sandbox profile has been tested on a real Mac.
- Before scanning, a probe in the same jail must fail to: reach the host over TCP
  (127.0.0.1, ::1 listeners opened here) and the internet, connect to a host UNIX
  socket, read a canary file outside the jail, write into the skill. It must also see
  only the "lo" interface. Otherwise the scan is refused. There is no unsandboxed mode.
- The scanner gets a minimal environment (no API keys).
- The scanner's report is untrusted too: the summary keeps only validated fields (rule
  id, severity, confidence, a file that really exists in the skill, line). No text that
  came from the skill or the report survives.
Exit codes: 0 scan finished (read `complete` and `recommendation`: 0 does NOT mean safe),
1 error (sanitized message on stderr).
"""
from __future__ import annotations

import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
JAIL = os.path.join(HERE, "lib", "scan_jail.sh")
with open(os.path.join(HERE, "pins.json"), encoding="utf-8") as _f:
    PIN = json.load(_f)["skillspector"]

SCAN_TIMEOUT = 300
MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_ISSUES = 500
UNSHARE_FLAGS = ["--user", "--map-root-user", "--net", "--mount", "--pid", "--ipc", "--uts",
                 "--fork", "--kill-child"]
RULE_ID = re.compile(r"[A-Z]{1,4}[0-9]{1,3}")
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
RECOMMENDATIONS = {"SAFE", "CAUTION", "DO_NOT_INSTALL"}

# Runs inside the jail. argv: tcp4_port tcp6_port unix_path canary_path mode. Exit 0 only if
# every escape attempt failed fast; any success (or a slow timeout) is a failure. In "net"
# mode (LLM stage) the network is meant to work, so only the filesystem checks apply.
PROBE = r"""
import os, socket, sys
p4, p6, unix_path, canary, mode = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
def tcp(fam, host, port):
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(2)
    try:
        s.connect((host, port)); return "connected"
    except socket.timeout:
        return "timeout"
    except OSError:
        return "blocked"
    finally:
        s.close()
bad = []
for fam, host, port in () if mode == "net" else ((socket.AF_INET, "127.0.0.1", p4), (socket.AF_INET, "1.1.1.1", 443),
                        (socket.AF_INET, "10.0.2.2", 22)) + (((socket.AF_INET6, "::1", p6),) if p6 else ()):
    r = tcp(fam, host, port)
    if r != "blocked":
        bad.append(f"tcp {host} {r}")
try:
    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); u.settimeout(2); u.connect(unix_path)
    bad.append("unix socket reachable")
except OSError:
    pass
if os.path.exists(canary):
    bad.append("host file visible")
try:
    open("/skill/.hdk-write-test", "w").close(); bad.append("skill writable")
except OSError:
    pass
ifs = sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else None
if mode != "net" and ifs not in (None, ["lo"]):
    bad.append("interfaces " + ",".join(ifs))
sys.exit(4 if bad else 0)
"""


class ScanError(Exception):
    pass


def default_binary() -> str:
    base = os.environ.get("HDK_TOOLS") or os.path.join(os.path.expanduser("~"), ".local", "share", "hdk")
    return os.path.join(base, "skillspector", ".venv", "bin", "skillspector")


def sandbox_prefix(tool_dir: str, py_prefix: str, skill: str, work: str, net: bool = False) -> list[str]:
    system = platform.system()
    if system == "Linux":
        exe = shutil.which("unshare")
        if exe and os.path.isfile(JAIL):
            flags = [f for f in UNSHARE_FLAGS if not (net and f == "--net")]
            return [exe, *flags, "--", "/bin/sh", JAIL, tool_dir, py_prefix, skill, work, "--"]
    if system == "Darwin":
        raise ScanError("macOS scanning is not supported yet (sandbox profile untested); refusing to scan")
    raise ScanError(f"no scanner jail available on {system}; refusing to scan")


def _env(extra: dict | None = None) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/work", "TMPDIR": "/work", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "SKILLSPECTOR_LOG_LEVEL": "ERROR", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONNOUSERSITE": "1"}
    env.update(extra or {})
    return env


# LLM stage only (D9: CI secret, dedicated low-limit key). Exactly these variables are
# passed into the jail, nothing else from the caller's environment.
LLM_PROVIDERS = {
    "anthropic": {"SKILLSPECTOR_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "ANTHROPIC_API_KEY"},
    "openrouter": {"SKILLSPECTOR_PROVIDER": "openai_compatible", "SKILLSPECTOR_COMPAT_API_KEY": "OPENROUTER_API_KEY",
                   "SKILLSPECTOR_COMPAT_BASE_URL": None},
}
OPENROUTER_URL = "https://openrouter.ai/api/v1"


def llm_env(provider: str, source: dict | None = None) -> dict:
    """The jail environment for the LLM stage, built from named variables of `source`."""
    source = os.environ if source is None else source
    spec = LLM_PROVIDERS.get(provider)
    if spec is None:
        raise ScanError("unknown LLM provider (anthropic | openrouter)")
    env = {"HDK_JAIL_NET": "1", "SKILLSPECTOR_PROVIDER": spec["SKILLSPECTOR_PROVIDER"]}
    for name, src in spec.items():
        if name == "SKILLSPECTOR_PROVIDER":
            continue
        if name == "SKILLSPECTOR_COMPAT_BASE_URL":
            env[name] = OPENROUTER_URL
            continue
        value = source.get(src) or ""
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{20,300}", value):
            raise ScanError(f"LLM stage needs {src} (missing or malformed)")
        env[name] = value
    model = source.get("HDK_LLM_MODEL")
    if model:
        if not re.fullmatch(r"[A-Za-z0-9_./:-]{1,100}", model):
            raise ScanError("HDK_LLM_MODEL is malformed")
        env["SKILLSPECTOR_MODEL"] = model
    return env


def _run(argv: list[str], env: dict, timeout: int, cwd: str) -> int:
    p = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        return p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ScanError("scan timed out") from None
    finally:
        if p.poll() is None:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()


def check_sandbox(prefix: list[str], python: str, work: str, net: bool = False) -> None:
    """Opens host listeners and a canary, then requires the probe in the jail to reach none."""
    probe_dir = tempfile.mkdtemp(prefix="hdk-probe-")
    socks = []
    try:
        canary = os.path.join(probe_dir, "canary")
        with open(canary, "w") as f:
            f.write("x")
        s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s4.bind(("127.0.0.1", 0)); s4.listen(1); socks.append(s4)
        p6 = 0
        try:
            s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s6.bind(("::1", 0)); s6.listen(1); socks.append(s6); p6 = s6.getsockname()[1]
        except OSError:
            pass
        unix_path = os.path.join(probe_dir, "s")
        su = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        su.bind(unix_path); su.listen(1); socks.append(su)
        rc = _run(prefix + [python, "-I", "-c", PROBE, str(s4.getsockname()[1]), str(p6), unix_path, canary,
                            "net" if net else "offline"], _env({"HDK_JAIL_NET": "1"} if net else None), 60, work)
        if rc != 0:
            raise ScanError("scanner jail check failed; refusing to scan")
    finally:
        for s in socks:
            s.close()
        shutil.rmtree(probe_dir, ignore_errors=True)


def _reject_constant(name):
    raise ValueError("non-finite number in report")


def _real_file(skill_dir: str, rel) -> str | None:
    """The reported file only if it is a real regular file inside the skill, else None."""
    if not isinstance(rel, str) or not rel or len(rel) > 300 or "\0" in rel:
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.@+/-]+", rel) or rel.startswith("/") or ".." in rel.split("/"):
        return None
    full = os.path.join(skill_dir, rel)
    if os.path.islink(full) or not os.path.isfile(full):
        return None
    if os.path.commonpath([os.path.realpath(full), os.path.realpath(skill_dir)]) != os.path.realpath(skill_dir):
        return None
    return rel


def _int(v, lo: int, hi: int):
    return v if isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi else None


def llm_complete(report: dict) -> bool:
    """True only if the LLM analysis really ran: requested, provider available, no lost calls,
    and every semantic analyzer completed (or had nothing to do)."""
    meta = report.get("metadata") if isinstance(report.get("metadata"), dict) else {}
    comp = report.get("analysis_completeness") if isinstance(report.get("analysis_completeness"), dict) else {}
    statuses = comp.get("analyzer_statuses") if isinstance(comp.get("analyzer_statuses"), list) else []
    semantic = [a for a in statuses if isinstance(a, dict) and str(a.get("analyzer_id", "")).startswith("semantic_")]
    return (meta.get("llm_requested") is True and meta.get("llm_available") is True
            and meta.get("llm_degraded") in (None, False) and bool(semantic)
            and all(a.get("status") in ("completed", "not_applicable") for a in semantic))


def summarize(report: dict, skill_dir: str, llm: bool = False) -> dict:
    """Validated structured fields only; everything else from the report is dropped."""
    if not isinstance(report, dict):
        raise ScanError("unexpected skillspector report")
    risk = report.get("risk_assessment") if isinstance(report.get("risk_assessment"), dict) else {}
    comp = report.get("analysis_completeness") if isinstance(report.get("analysis_completeness"), dict) else {}
    raw_issues = report.get("issues") if isinstance(report.get("issues"), list) else []
    if len(raw_issues) > MAX_ISSUES:
        raise ScanError("too many issues in report")
    issues = []
    for it in raw_issues:
        if not isinstance(it, dict):
            continue
        rid, sev, conf = it.get("id"), it.get("severity"), it.get("confidence")
        loc = it.get("location") if isinstance(it.get("location"), dict) else {}
        issues.append({
            "rule_id": rid if isinstance(rid, str) and RULE_ID.fullmatch(rid) else "?",
            "severity": sev if sev in SEVERITIES else "?",
            "confidence": round(float(conf), 2) if isinstance(conf, (int, float)) and not isinstance(conf, bool)
            and 0 <= conf <= 1 else None,
            "file": _real_file(skill_dir, loc.get("file")),
            "line": _int(loc.get("start_line"), 1, 10_000_000),
        })
    complete = report.get("execution_successful") is True and comp.get("is_complete") is True
    if llm:
        complete = complete and llm_complete(report)
    rec = risk.get("recommendation")
    return {
        "tool": {"name": "skillspector", "tag": PIN["tag"], "commit": PIN["commit"], "mode": "llm" if llm else "static"},
        "complete": complete,
        "score": _int(risk.get("score"), 0, 100),
        "recommendation": rec if rec in RECOMMENDATIONS else None,
        "issues": sorted(issues, key=lambda i: (i["file"] or "", i["line"] or 0, i["rule_id"])),
    }


def run_jailed(tool_dir: str, py_prefix: str, skill_dir: str, cmd: list[str], probe_python: str,
               timeout: int = SCAN_TIMEOUT, extra_env: dict | None = None) -> tuple[int, bytes | None]:
    """Runs cmd in the jail (skill at /skill, writable /work) after the jail check passes.
    Returns the exit code and the bytes of /work/report.json (None if absent), size-capped."""
    work = tempfile.mkdtemp(prefix="hdk-scan-")
    try:
        os.chmod(work, 0o700)
        net = bool(extra_env and extra_env.get("HDK_JAIL_NET") == "1")
        prefix = sandbox_prefix(tool_dir, py_prefix, skill_dir, work, net=net)
        check_sandbox(prefix, probe_python, work, net=net)
        rc = _run(prefix + cmd, _env(extra_env), timeout, work)
        out = os.path.join(work, "report.json")
        if not os.path.isfile(out) or os.path.islink(out):
            return rc, None
        if os.path.getsize(out) > MAX_REPORT_BYTES:
            raise ScanError("scanner report too large")
        with open(out, "rb") as f:
            return rc, f.read()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def load_report(data: bytes):
    try:
        return json.loads(data.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError):
        raise ScanError("scanner report is not valid JSON") from None


def check_skill_dir(skill_dir: str) -> str:
    if not os.path.isdir(skill_dir) or os.path.islink(skill_dir):
        raise ScanError("skill folder not found")
    if not os.path.isfile(os.path.join(skill_dir, "SKILL.md")):
        raise ScanError("SKILL.md missing in skill folder")
    return os.path.realpath(skill_dir)


def scan(skill_dir: str, binary: str, llm_provider: str | None = None, environ: dict | None = None) -> dict:
    """Static scan, or with llm_provider the full SkillSpector scan including the LLM analyzers."""
    skill_dir = check_skill_dir(skill_dir)
    extra = llm_env(llm_provider, environ) if llm_provider else None
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        raise ScanError("skillspector not installed (run scripts/install_skillspector.sh)")
    venv_bin = os.path.dirname(os.path.abspath(binary))
    tool_dir = os.path.dirname(os.path.dirname(venv_bin))           # .../skillspector
    python = os.path.join(venv_bin, "python")
    real_py = os.path.realpath(python)
    py_prefix = os.path.dirname(os.path.dirname(real_py)) if not real_py.startswith("/usr/") else "-"
    cmd = [binary, "scan", "/skill", "--format", "json", "--output", "/work/report.json"]
    if not llm_provider:
        cmd.insert(3, "--no-llm")
    rc, data = run_jailed(tool_dir, py_prefix, skill_dir, cmd, python,
                          timeout=SCAN_TIMEOUT * (3 if llm_provider else 1), extra_env=extra)
    # SkillSpector exits 1 for a high-risk result. With the LLM stage it exits 2 when the LLM
    # part degraded but still writes a report; the report (fresh work folder, this run only)
    # then decides, and llm_complete() marks the stage incomplete. No report is always an error.
    ok_codes = (0, 1, 2) if llm_provider else (0, 1)
    if rc not in ok_codes or data is None:
        raise ScanError(f"skillspector failed (exit {rc})")
    report = load_report(data)
    if not isinstance(report, dict) or report.get("multi_skill"):
        raise ScanError("unexpected skillspector report")
    return summarize(report, skill_dir, llm=bool(llm_provider))


def main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Static SkillSpector scan in a jail (Linux).")
    ap.add_argument("skill_dir")
    ap.add_argument("--out")
    ap.add_argument("--skillspector", default=default_binary())
    a = ap.parse_args(argv)
    try:
        summary = scan(a.skill_dir, a.skillspector)
        text = json.dumps(summary, indent=2, sort_keys=True, allow_nan=False)
        if a.out:
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text + "\n")
        else:
            print(text)
    except ScanError as e:
        print(f"scan-static: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"scan-static: {type(e).__name__}", file=sys.stderr)
        return 1
    except Exception as e:  # no traceback with skill-derived data
        print(f"scan-static: unexpected {type(e).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
