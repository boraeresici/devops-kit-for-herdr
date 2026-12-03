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
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import llm_proxy  # noqa: E402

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

# Runs inside the jail. argv: tcp4_port tcp6_port unix_path canary_path abstract_name.
# Exit 0 only if every escape attempt failed fast; any success (or a slow timeout) fails.
PROBE = r"""
import os, socket, sys
p4, p6, unix_path, canary, abstract = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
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
for fam, host, port in ((socket.AF_INET, "127.0.0.1", p4), (socket.AF_INET, "1.1.1.1", 443),
                        (socket.AF_INET, "10.0.2.2", 22)) + (((socket.AF_INET6, "::1", p6),) if p6 else ()):
    r = tcp(fam, host, port)
    if r != "blocked":
        bad.append(f"tcp {host} {r}")
try:
    u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); u.settimeout(2); u.connect(unix_path)
    bad.append("unix socket reachable")
except OSError:
    pass
try:
    a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); a.settimeout(2); a.connect("\0" + abstract)
    bad.append("abstract socket reachable")
except OSError:
    pass
if os.path.exists(canary):
    bad.append("host file visible")
try:
    open("/skill/.hdk-write-test", "w").close(); bad.append("skill writable")
except OSError:
    pass
# RT1-01: no capabilities, not root, and no (re)mounting possible.
import ctypes
st = open("/proc/self/status").read()
cap = [l.split()[1] for l in st.splitlines() if l.startswith("CapEff:")]
if not cap or int(cap[0], 16) != 0:
    bad.append("capabilities left")
if os.getuid() == 0 or os.geteuid() == 0:
    bad.append("still root")
libc = ctypes.CDLL(None, use_errno=True)
MS_RDONLY, MS_REMOUNT, MS_BIND = 1, 32, 4096
if libc.mount(None, b"/skill", None, MS_REMOUNT | MS_BIND, None) == 0:
    bad.append("remount allowed")
if libc.mount(b"none", b"/work", b"tmpfs", 0, None) == 0:
    bad.append("tmpfs mount allowed")
if libc.unshare(0x10000000) == 0:  # CLONE_NEWUSER: a nested namespace would hold capabilities again
    bad.append("nested user namespace allowed")
ifs = sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else None
if ifs not in (None, ["lo"]):
    bad.append("interfaces " + ",".join(ifs))
sys.exit(4 if bad else 0)
"""


class ScanError(Exception):
    pass


def default_binary() -> str:
    base = os.environ.get("HDK_TOOLS") or os.path.join(os.path.expanduser("~"), ".local", "share", "hdk")
    return os.path.join(base, "skillspector", ".venv", "bin", "skillspector")


def sandbox_prefix(tool_dir: str, py_prefix: str, skill: str, work: str) -> list[str]:
    system = platform.system()
    if system == "Linux":
        exe = shutil.which("unshare")
        if exe and os.path.isfile(JAIL):
            return [exe, *UNSHARE_FLAGS, "--", "/bin/sh", JAIL, tool_dir, py_prefix, skill, work, "--"]
    if system == "Darwin":
        raise ScanError("macOS scanning is not supported yet (sandbox profile untested); refusing to scan")
    raise ScanError(f"no scanner jail available on {system}; refusing to scan")


def _env(extra: dict | None = None) -> dict:
    env = {"PATH": "/usr/bin:/bin", "HOME": "/work", "TMPDIR": "/work", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
           "SKILLSPECTOR_LOG_LEVEL": "ERROR", "NO_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1",
           "PYTHONNOUSERSITE": "1"}
    env.update(extra or {})
    return env


# LLM stage only (D9: CI secret, dedicated low-limit key). The key stays on the host in
# llm_proxy; the jail gets a dummy key and a base URL pointing at the in-jail relay.
LLM_KEY_VARS = {"anthropic": "ANTHROPIC_API_KEY", "openrouter": "OPENROUTER_API_KEY"}
RELAY_PORT = 8787
DUMMY_KEY = "hdk-proxy-placeholder-key-not-a-secret"


def llm_setup(provider: str, source: dict | None = None) -> tuple[dict, str]:
    """(environment for the jail, real API key for the host proxy). Only named variables of
    `source` are read; nothing else from the caller's environment reaches the jail."""
    source = os.environ if source is None else source
    if provider not in LLM_KEY_VARS:
        raise ScanError("unknown LLM provider (anthropic | openrouter)")
    var = LLM_KEY_VARS[provider]
    key = (source.get(var) or "").strip()  # a pasted secret often ends with a newline
    if not key:
        raise ScanError(f"LLM stage needs {var}: not set (check the secret name and that the job "
                        "runs in the environment that holds it)")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{20,300}", key):
        # Never print the key; length and character classes are enough to diagnose.
        raise ScanError(f"LLM stage needs {var}: malformed ({len(key)} characters; allowed are "
                        "A-Z a-z 0-9 _ . : - and 20-300 characters; spaces or quotes inside?)")
    base = f"http://127.0.0.1:{RELAY_PORT}"
    if provider == "anthropic":
        env = {"SKILLSPECTOR_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": DUMMY_KEY, "ANTHROPIC_BASE_URL": base}
    else:
        env = {"SKILLSPECTOR_PROVIDER": "openai_compatible", "SKILLSPECTOR_COMPAT_API_KEY": DUMMY_KEY,
               "SKILLSPECTOR_COMPAT_BASE_URL": base + "/api/v1"}
    # One pinned model for every analyzer; the proxy refuses any other model name.
    model = source.get("HDK_LLM_MODEL") or ""
    if not re.fullmatch(r"[A-Za-z0-9_./-]{1,100}", model):
        raise ScanError("LLM stage needs HDK_LLM_MODEL (a pinned model name)")
    env["SKILLSPECTOR_MODEL"] = model
    return env, key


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


def check_sandbox(prefix: list[str], python: str, work: str) -> None:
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
        abstract = "hdk-probe-" + os.urandom(8).hex()
        sa = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sa.bind("\0" + abstract); sa.listen(1); socks.append(sa)
        rc = _run(prefix + [python, "-I", "-c", PROBE, str(s4.getsockname()[1]), str(p6), unix_path, canary,
                            abstract], _env(), 60, work)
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


LLM_ANALYZERS = ("mcp_tool_poisoning", "semantic_developer_intent", "semantic_quality_policy",
                 "semantic_security_discovery", "meta_analyzer")


def llm_incomplete_reason(report: dict) -> str | None:
    """None if the LLM analysis really ran: requested, provider available, not degraded, at
    least one LLM call and every call succeeded, and each LLM analyzer completed (or had nothing
    to do; meta_analyzer may be skipped when there was nothing to filter). Otherwise a short
    reason built from fixed words and validated names, safe to print publicly."""
    meta = report.get("metadata") if isinstance(report.get("metadata"), dict) else {}
    comp = report.get("analysis_completeness") if isinstance(report.get("analysis_completeness"), dict) else {}
    statuses = comp.get("analyzer_statuses") if isinstance(comp.get("analyzer_statuses"), list) else []
    ids = [a.get("analyzer_id") for a in statuses if isinstance(a, dict)]
    if len(ids) != len(set(ids)):
        return "duplicate_analyzer"  # the same analyzer reported twice: do not guess which one is true
    by_id = {a.get("analyzer_id"): a.get("status") for a in statuses if isinstance(a, dict)}
    attempted, succeeded = meta.get("llm_calls_attempted"), meta.get("llm_calls_succeeded")
    if _int(attempted, 1, 10**6) is None:
        return "no_llm_calls_attempted"
    if succeeded != attempted:
        return f"llm_calls_failed:{_int(succeeded, 0, 10**6)}/{attempted}"
    for flag, want in (("llm_requested", True), ("llm_available", True)):
        if meta.get(flag) is not want:
            return f"{flag}={meta.get(flag) if isinstance(meta.get(flag), bool) else 'missing'}"
    # SkillSpector v2.13.7 (nodes/report.py) sets llm_degraded only to True, and only with an
    # llm_error; a clean run has neither key (second CI run). Absent or False is clean.
    if "llm_degraded" in meta and meta["llm_degraded"] is not False:
        return "llm_degraded=true"
    if "llm_error" in meta:
        return "llm_error"
    for aid in LLM_ANALYZERS:
        status = by_id.get(aid)
        if aid == "meta_analyzer" and status is None:
            continue
        if status not in ("completed", "not_applicable"):
            shown = status if isinstance(status, str) and re.fullmatch(r"[a-z_]{1,30}", status) else "other"
            return f"analyzer:{aid}={shown if status is not None else 'missing'}"
    if not any(by_id.get(a) == "completed" for a in LLM_ANALYZERS):
        return "no_llm_analyzer_completed"
    return None


def llm_complete(report: dict) -> bool:
    return llm_incomplete_reason(report) is None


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
    reason = None
    if report.get("execution_successful") is not True:
        reason = "execution_failed"
    elif comp.get("is_complete") is not True:
        # Which analyzers did not complete (validated names), to tell a fix from a policy matter.
        bad = []
        for a in comp.get("analyzer_statuses") if isinstance(comp.get("analyzer_statuses"), list) else []:
            ignore = ("completed", "not_applicable") + (() if llm else ("disabled",))  # LLM analyzers are off in static mode
            if isinstance(a, dict) and a.get("status") not in ignore:
                aid, st = a.get("analyzer_id"), a.get("status")
                ok = lambda v: isinstance(v, str) and re.fullmatch(r"[a-z_]{1,40}", v)
                bad.append(f"{aid if ok(aid) else 'other'}={st if ok(st) else 'other'}")
        reason = "analysis_incomplete" + (":" + ",".join(sorted(bad)[:8]) if bad else "")
    elif llm:
        reason = llm_incomplete_reason(report)
    complete = reason is None
    rec = risk.get("recommendation")
    return {
        "tool": {"name": "skillspector", "tag": PIN["tag"], "commit": PIN["commit"], "mode": "llm" if llm else "static"},
        "complete": complete,
        "incomplete_reason": reason,
        "score": _int(risk.get("score"), 0, 100),
        "recommendation": rec if rec in RECOMMENDATIONS else None,
        "issues": sorted(issues, key=lambda i: (i["file"] or "", i["line"] or 0, i["rule_id"])),
    }


def _check_prefix(p: str) -> None:
    """A prefix bound into the jail must look like a Python install and not expose wide host
    folders (RT1 review issue 9): bin/python*, lib/python*, at least three levels deep, and not
    an ancestor of the home, temp or repository folder."""
    import glob
    real = os.path.realpath(p)
    deep = len([x for x in real.split(os.sep) if x]) >= 3
    looks = glob.glob(os.path.join(real, "bin", "python*")) and glob.glob(os.path.join(real, "lib", "python*"))
    shadow = [os.path.expanduser("~"), tempfile.gettempdir(), os.path.dirname(HERE)]
    covers = any(os.path.realpath(x) == real or os.path.realpath(x).startswith(real + os.sep) for x in shadow)
    if not (deep and looks) or covers:
        raise ScanError("interpreter prefix is not a plain Python install: " + real[:120])


def interpreter_prefixes(python: str) -> str:
    """Every prefix along the interpreter's symlink chain (newer uv adds a version alias link,
    RT1-08), ":"-separated for scan_jail.sh; prefixes under /usr are already in the jail."""
    prefixes, path, seen = [], os.path.abspath(python), set()
    for _ in range(16):
        if not os.path.islink(path) or path in seen:
            break
        seen.add(path)
        target = os.readlink(path)
        path = os.path.normpath(os.path.join(os.path.dirname(path), target))
        prefix = os.path.dirname(os.path.dirname(path))
        if not prefix.startswith("/usr/") and prefix not in prefixes:
            prefixes.append(prefix)
    real = os.path.dirname(os.path.dirname(os.path.realpath(python)))
    if not real.startswith("/usr/") and real not in prefixes:
        prefixes.append(real)
    own = os.path.dirname(os.path.dirname(os.path.abspath(python)))  # the venv: bound as the tool folder
    prefixes = [p for p in prefixes if p not in ("/usr", own)]
    for p in prefixes:
        _check_prefix(p)
    if any(":" in p for p in prefixes):
        raise ScanError("interpreter path contains ':'")
    return ":".join(prefixes) or "-"


def run_jailed(tool_dir: str, py_prefix: str, skill_dir: str, cmd: list[str], probe_python: str,
               timeout: int = SCAN_TIMEOUT, extra_env: dict | None = None,
               proxy: tuple[str, str] | None = None, stats: dict | None = None) -> tuple[int, bytes | None]:
    """Runs cmd in the jail (skill at /skill, writable /work) after the jail check passes.
    Returns the exit code and the bytes of /work/report.json (None if absent), size-capped."""
    work = tempfile.mkdtemp(prefix="hdk-scan-")
    copy = tempfile.mkdtemp(prefix="hdk-skill-")
    try:
        os.chmod(work, 0o700)
        # Each stage reads its own throw-away copy, outside /work: whatever one stage might do,
        # the next stage still sees the original content (RT1-01 defence in depth).
        private = os.path.join(copy, "skill")
        _copy_tree(skill_dir, private)
        prefix = sandbox_prefix(tool_dir, py_prefix, private, work)
        check_sandbox(prefix, probe_python, work)
        if proxy is None:
            rc = _run(prefix + cmd, _env(extra_env), timeout, work)
        else:
            # LLM stage: host proxy on /work/llm.sock, relay inside the jail on 127.0.0.1.
            with open(os.path.join(work, "relay.py"), "w") as f:
                f.write(llm_proxy.RELAY)
            wrapped = ["/bin/sh", "-c",
                       '"$0" -I /work/relay.py "$1" /work/llm.sock /work/.relay-ready & i=0; '
                       'while [ ! -e /work/.relay-ready ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done; '
                       'shift 1; exec "$@"', probe_python, str(RELAY_PORT), *cmd]
            with llm_proxy.LlmProxy(proxy[0], proxy[1], os.path.join(work, "llm.sock"),
                                    model=(extra_env or {}).get("SKILLSPECTOR_MODEL", "")) as px:
                rc = _run(prefix + wrapped, _env(extra_env), timeout, work)
                if stats is not None:
                    stats.update(requests=px.count, succeeded=px.succeeded, refused=px.refused,
                                 refusals=dict(px.refusals), statuses=dict(px.statuses),
                                 error_types=dict(px.error_types), unexpected_fields=sorted(px.unexpected_fields))
        out = os.path.join(work, "report.json")
        if not os.path.isfile(out) or os.path.islink(out):
            return rc, None
        if os.path.getsize(out) > MAX_REPORT_BYTES:
            raise ScanError("scanner report too large")
        with open(out, "rb") as f:
            return rc, f.read()
    finally:
        shutil.rmtree(work, ignore_errors=True)
        _remove_copy(copy)


def _remove_copy(root: str) -> None:
    """The private copy has read-only folders; make them writable so a non-root user can
    remove it (RT1 review issue 8). Hostile content must not stay behind in the temp folder."""
    for dirpath, dirs, _ in os.walk(root):
        for d in dirs:
            os.chmod(os.path.join(dirpath, d), 0o700)
    os.chmod(root, 0o700)
    shutil.rmtree(root)


def _copy_tree(src: str, dst: str) -> None:
    """Regular files and folders only (the quarantine has nothing else); read-only copy."""
    os.mkdir(dst, 0o755)
    for name in sorted(os.listdir(src)):
        s, d = os.path.join(src, name), os.path.join(dst, name)
        st = os.lstat(s)
        if stat.S_ISDIR(st.st_mode):
            _copy_tree(s, d)
            os.chmod(d, 0o555)
        elif stat.S_ISREG(st.st_mode):
            shutil.copyfile(s, d, follow_symlinks=False)
            os.chmod(d, 0o555 if st.st_mode & 0o111 else 0o444)
        else:
            raise ScanError("skill holds a link or special file")
    os.chmod(dst, 0o555)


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
    extra, key = llm_setup(llm_provider, environ) if llm_provider else (None, None)
    if not (os.path.isfile(binary) and os.access(binary, os.X_OK)):
        raise ScanError("skillspector not installed (run scripts/install_skillspector.sh)")
    venv_bin = os.path.dirname(os.path.abspath(binary))
    tool_dir = os.path.dirname(os.path.dirname(venv_bin))           # .../skillspector
    python = os.path.join(venv_bin, "python")
    py_prefix = interpreter_prefixes(python)
    cmd = [binary, "scan", "/skill", "--format", "json", "--output", "/work/report.json"]
    if not llm_provider:
        cmd.insert(3, "--no-llm")
    stats: dict = {}
    rc, data = run_jailed(tool_dir, py_prefix, skill_dir, cmd, python,
                          timeout=SCAN_TIMEOUT * (3 if llm_provider else 1), extra_env=extra,
                          proxy=(llm_provider, key) if llm_provider else None, stats=stats)
    # SkillSpector exits 1 for a high-risk result. With the LLM stage it exits 2 when the LLM
    # part degraded but still writes a report; the report (fresh work folder, this run only)
    # then decides, and llm_complete() marks the stage incomplete. No report is always an error.
    ok_codes = (0, 1, 2) if llm_provider else (0, 1)
    if rc not in ok_codes or data is None:
        raise ScanError(f"skillspector failed (exit {rc})")
    report = load_report(data)
    if not isinstance(report, dict) or report.get("multi_skill"):
        raise ScanError("unexpected skillspector report")
    summary = summarize(report, skill_dir, llm=bool(llm_provider))
    if llm_provider:
        summary["tool"]["provider"] = llm_provider
        summary["tool"]["model"] = extra["SKILLSPECTOR_MODEL"]
        sent, succeeded = stats.get("requests", 0), stats.get("succeeded", 0)
        summary["llm_requests"] = {"sent": sent, "succeeded": succeeded, "refused": stats.get("refused", 0),
                                   "refusals": stats.get("refusals", {}), "statuses": stats.get("statuses", {}),
                                   "error_types": stats.get("error_types", {}),
                                   "unexpected_fields": stats.get("unexpected_fields", [])}
        meta = report.get("metadata") if isinstance(report.get("metadata"), dict) else {}
        ok = meta.get("llm_calls_succeeded")
        # The report must not claim more successful calls than the provider actually answered
        # with 2xx through the proxy (RT1-05: counting sent requests was not enough).
        if not (isinstance(ok, int) and not isinstance(ok, bool) and 1 <= ok <= succeeded):
            summary["complete"] = False
    return summary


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
