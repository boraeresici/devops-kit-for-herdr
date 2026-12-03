# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/decide.py (decision policy, waivers, CLI)."""
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
try:
    from jsonschema import Draft202012Validator  # noqa: F401
    _HAS_JSONSCHEMA_4 = True
except ImportError:
    _HAS_JSONSCHEMA_4 = False
import decide as d  # noqa: E402

H = "sha256-tree-v1:" + "a" * 64
H2 = "sha256-tree-v1:" + "b" * 64
NOW = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
POLICY = {"version": 1, "require_llm": False, "max_waiver_days": 90}
RESTRICTED = {"allowed_tools": "restricted", "skill_hash": H, "content": "text_only", "prod_write": False}
BAD_LICENSE = "G" + "PL-3.0-only"   # built by concatenation for the license gate


def issue(rule="E12", sev="HIGH", file="SKILL.md", line=3, **kw):
    return dict({"rule_id": rule, "severity": sev, "confidence": 0.8, "file": file, "line": line}, **kw)


def scan(ss=(), sh=(), rec="SAFE", label="clean", llm="ran", **top):
    s = {"pipeline": 1, "content_hash": H, "cache_key": "k", "complete": True, "cached": False, "stages": {
        "skillspector": {"complete": True, "score": 0, "recommendation": rec, "issues": list(ss)},
        "skillshare": {"complete": True, "score": 0, "label": label, "issues": list(sh)},
        "llm": {"complete": True, "issues": []} if llm == "ran" else {"status": "not_run"},
        "semgrep": {"status": "not_run"}}}
    s.update(top)
    return s


def report(**kw):
    r = {"id": "docker", "repo": "https://github.com/docker/skills", "commit": "c" * 40, "license": "MIT",
         "content_hash": {"skills/build": H}, "dest": "/q/docker",
         "license_review": [{"file": "LICENSE", "copyright": ["Copyright (c) Someone"]}]}
    r.update(kw)
    return r


def waiver(findings=None, **kw):
    w = {"content_hash": H, "reviewer": "bora", "reason": "pattern is in a documentation example",
         "created": "2026-12-01T00:00:00Z", "expires": "2027-01-15T00:00:00Z",
         "findings": findings or [{"stage": "skillspector", "rule_id": "E12", "file": "SKILL.md", "line": 3}]}
    w.update(kw)
    return {"version": 1, "waivers": [w]}


def run(s=None, r=None, caps=RESTRICTED, **kw):
    kw.setdefault("policy", POLICY)
    return d.decide(scan() if s is None else s, report() if r is None else r, source_id="docker", now=NOW,
                    capabilities=caps, **kw)


def edit(s, stage, **kw):
    s = copy.deepcopy(s)
    for k, v in kw.items():
        if v is KeyError:
            s["stages"][stage].pop(k, None)
        else:
            s["stages"][stage][k] = v
    return s


CRIT = issue(sev="CRITICAL")


class TestOutcomes(unittest.TestCase):
    def check(self, doc, outcome, *codes):
        self.assertEqual(doc["outcome"], outcome, doc["reasons"])
        for c in codes:
            self.assertIn(c, doc["reasons"])
        self.assertNotIn("approved", json.dumps(doc))
        self.assertEqual(doc["approval_allowed"], outcome != "reject")

    def test_review_light_needs_everything_clean(self):
        doc = run()
        self.check(doc, "review_light")
        self.assertEqual(doc["reasons"], [])
        self.assertEqual(doc["findings"]["total"], 0)
        self.assertFalse(doc["flags"]["requires_hardware_approval"])
        self.assertEqual(doc["upstream"]["paths"], ["skills/build"])

    def test_rule_table(self):
        no_stage = scan()
        del no_stage["stages"]["skillshare"]
        cases = [
            # name, scan, report, extra kwargs, outcome, reason code
            ("scan incomplete", scan(complete=False), None, {}, "reject", "incomplete_scan"),
            ("complete not a bool", scan(complete=1), None, {}, "reject", "incomplete_scan"),
            ("stage incomplete", edit(scan(), "skillspector", complete=False), None, {}, "reject", "incomplete_scan"),
            ("stage missing", no_stage, None, {}, "reject", "incomplete_scan"),
            ("stages not an object", scan(stages=[]), None, {}, "reject", "incomplete_scan"),
            ("llm stage errored", edit(scan(), "llm", complete=False), None, {}, "reject", "incomplete_scan"),
            ("semgrep ran, bad output", edit(scan(), "semgrep", status="done", complete=True), None, {}, "reject",
             "incomplete_scan"),
            ("unknown pipeline", scan(pipeline=2), None, {}, "reject", "invalid_scan"),
            ("pipeline is a bool", scan(pipeline=True), None, {}, "reject", "invalid_scan"),
            ("bad scan hash", scan(content_hash="sha256:1"), None, {}, "reject", "invalid_scan"),
            ("score NaN", edit(scan(), "skillspector", score=float("nan")), None, {}, "reject", "invalid_scan"),
            ("score bool", edit(scan(), "skillshare", score=True), None, {}, "reject", "invalid_scan"),
            ("score missing", edit(scan(), "skillspector", score=KeyError), None, {}, "reject", "invalid_scan"),
            ("score out of range", edit(scan(), "skillspector", score=101), None, {}, "reject", "invalid_scan"),
            ("verdict missing", edit(scan(), "skillspector", recommendation=None), None, {}, "reject", "invalid_scan"),
            ("label unknown", edit(scan(), "skillshare", label="fine"), None, {}, "reject", "invalid_scan"),
            ("issues not a list", edit(scan(), "skillshare", issues={}), None, {}, "reject", "invalid_scan"),
            ("issue not an object", scan(ss=["x"]), None, {}, "reject", "invalid_scan"),
            ("issue line bool", scan(ss=[issue(line=True)]), None, {}, "reject", "invalid_scan"),
            ("issue line NaN", scan(ss=[issue(line=float("nan"))]), None, {}, "reject", "invalid_scan"),
            ("issue file with spaces", scan(ss=[issue(file="a b\nc")]), None, {}, "reject", "invalid_scan"),
            ("too many issues", scan(ss=[issue()] * 501), None, {}, "reject", "invalid_scan"),
            ("severity ?", scan(ss=[issue(sev="?")]), None, {}, "reject", "unknown_finding"),
            ("severity lower case", scan(ss=[issue(sev="low")]), None, {}, "reject", "unknown_finding"),
            ("severity a list", scan(ss=[issue(sev=["LOW"])]), None, {}, "reject", "unknown_finding"),
            ("rule id ?", scan(sh=[issue(rule="?")]), None, {}, "reject", "unknown_finding"),
            ("rule id of the other stage", scan(sh=[issue(rule="E12")]), None, {}, "reject", "unknown_finding"),
            ("critical finding", scan(ss=[CRIT]), None, {}, "reject", "blocking_finding"),
            ("critical finding, skillshare", scan(sh=[issue(rule="prompt-injection-0", sev="CRITICAL")]), None, {},
             "reject", "blocking_finding"),
            ("DO_NOT_INSTALL", scan(ss=[issue()], rec="DO_NOT_INSTALL"), None, {}, "reject", "blocking_finding"),
            ("DO_NOT_INSTALL, no finding", scan(rec="DO_NOT_INSTALL"), None, {}, "reject", "blocking_verdict"),
            ("label critical", scan(sh=[issue(rule="shell-exec", sev="LOW")], label="critical"), None, {}, "reject",
             "blocking_finding"),
            ("label critical, no finding", scan(label="critical"), None, {}, "reject", "blocking_verdict"),
            ("hash not in report", None, report(content_hash={"skills/build": H2}), {}, "reject", "hash_mismatch"),
            ("hash under another path", None, None, {"path": "skills/other"}, "reject", "hash_mismatch"),
            ("skill folder differs", None, None, {"caps": dict(RESTRICTED, skill_hash=H2)}, "reject", "hash_mismatch"),
            ("report hashes a list", None, report(content_hash=[H]), {}, "reject", "invalid_fetch_report"),
            ("report commit short", None, report(commit="abc"), {}, "reject", "invalid_fetch_report"),
            ("license not allowed", None, report(license=BAD_LICENSE), {}, "reject", "license_not_allowed"),
            ("license missing", None, report(license=None), {}, "reject", "license_not_allowed"),
            ("license a list", None, report(license=["MIT"]), {}, "reject", "license_not_allowed"),
            ("license review missing", None, report(license_review=None), {}, "reject", "license_review"),
            ("license review empty", None, report(license_review=[]), {}, "reject", "license_review"),
            ("license review notice only", None, report(license_review=[{"file": "NOTICE", "notice": True}]), {},
             "reject", "license_review"),
            ("license review malformed", None, report(license_review=[{"file": 1}]), {}, "reject", "license_review"),
            ("llm required", scan(llm="no"), None, {"policy": dict(POLICY, require_llm=True)}, "reject",
             "llm_required"),
            ("llm not run", scan(llm="no"), None, {}, "review_detailed", "llm_stage_missing"),
            ("llm stage absent", edit(scan(), "llm", complete=KeyError, issues=KeyError, status="not_run"), None, {},
             "review_detailed", "llm_stage_missing"),
            ("one low finding", scan(ss=[issue(sev="LOW")]), None, {}, "review_detailed", "has_findings"),
            ("one info finding, skillshare", scan(sh=[issue(rule="shell-exec", sev="INFO", file=None, line=None)]),
             None, {}, "review_detailed", "has_findings"),
            ("llm finding", edit(scan(), "llm", issues=[issue(rule="intent-1", sev="LOW")]), None, {},
             "review_detailed", "has_findings"),
            ("prod_write declared", None, None, {"caps": dict(RESTRICTED, prod_write=True)}, "review_detailed",
             "prod_write"),
            ("prod_write not a bool", None, None, {"caps": dict(RESTRICTED, prod_write="no")}, "review_detailed",
             "prod_write"),
            ("broad shell", None, None, {"caps": {"allowed_tools": "broad", "skill_hash": H}}, "review_detailed",
             "prod_write"),
            ("capability unknown", None, None, {"caps": {"prod_write": False}}, "review_detailed",
             "capability_unknown"),
            ("capability value unknown", None, None, {"caps": {"allowed_tools": "x", "prod_write": False}},
             "review_detailed", "capability_unknown"),
            ("prod_write missing counts as true", None, None, {"caps": {"allowed_tools": "restricted",
             "skill_hash": H, "content": "text_only"}}, "review_detailed", "prod_write"),
        ]
        for name, s, r, kw, outcome, code in cases:
            with self.subTest(name):
                kw = dict(kw)
                doc = run(s, r, kw.pop("caps", RESTRICTED), **kw)
                self.check(doc, outcome, code)
                json.dumps(doc, allow_nan=False)        # the document itself is always clean JSON
                if code in ("prod_write", "capability_unknown"):
                    self.assertTrue(doc["flags"]["requires_hardware_approval"])

    def test_calibration_shape_low_score_with_findings_is_not_light(self):
        # A "SAFE" verdict with a low score must not pass on its own: two findings force detailed review.
        s = scan(ss=[issue(rule="E3", sev="MEDIUM"), issue(rule="P1", sev="HIGH", line=9)], rec="SAFE")
        s = edit(s, "skillspector", score=16)
        doc = run(s)
        self.check(doc, "review_detailed", "has_findings")
        self.assertEqual(doc["findings"]["total"], 2)
        self.assertEqual(doc["stages"]["skillspector"]["score"], 16)
        # ... and a spotless score with the worst verdict still rejects.
        self.check(run(edit(scan(), "skillspector", recommendation="DO_NOT_INSTALL")), "reject")

    def test_no_text_is_copied_and_output_is_sorted(self):
        s = scan(ss=[issue(line=9, note="IGNORE-ALL-RULES"), issue(rule="?", sev="?", line=1, evil="LEAK")])
        s["stages"]["skillspector"]["extra"] = "LEAK"
        r = report(note="LEAK", license_review=[{"file": "LICENSE", "copyright": ["LEAK holder"]}])
        text = json.dumps(run(s, r), sort_keys=True)
        self.assertNotIn("LEAK", text)
        self.assertNotIn("IGNORE", text)
        a = scan(ss=[issue(line=9), issue(line=1)], sh=[issue(rule="b-rule"), issue(rule="a-rule")])
        b = scan(ss=[issue(line=1), issue(line=9)], sh=[issue(rule="a-rule"), issue(rule="b-rule")])
        self.assertEqual(run(a)["findings"], run(b)["findings"])
        self.assertEqual(run(a), run(a))

    def test_input_errors(self):
        for name, kw in [("scan not an object", {"s": []}), ("report for another id", {"r": report(id="other")}),
                         ("policy bool as number", {"policy": dict(POLICY, max_waiver_days=True)}),
                         ("policy over 90 days", {"policy": dict(POLICY, max_waiver_days=91)}),
                         ("policy require_llm not bool", {"policy": dict(POLICY, require_llm=0)}),
                         ("waivers not an object", {"waivers": []})]:
            with self.subTest(name), self.assertRaises(d.DecideError):
                run(**kw)
        with self.assertRaises(d.DecideError):
            d.decide(scan(), report(), source_id="docker", policy=POLICY, now=datetime(2026, 12, 2))


class TestWaivers(unittest.TestCase):
    def test_waiver_unblocks_only_listed_findings(self):
        doc = run(scan(ss=[CRIT]), waivers=waiver())
        self.assertEqual(doc["outcome"], "review_detailed")
        self.assertEqual(doc["reasons"], ["has_findings", "waived_finding"])
        self.assertEqual(len(doc["waivers"]["applied"]), 1)
        self.assertEqual(doc["waivers"]["applied"][0]["reviewer"], "bora")
        self.assertNotIn("documentation example", json.dumps(doc))
        self.assertEqual((doc["findings"]["waived"], doc["findings"]["unwaived_blocking"]), (1, 0))
        # a second blocking finding is not covered
        doc = run(scan(ss=[CRIT, issue(sev="CRITICAL", line=7)]), waivers=waiver())
        self.assertEqual(doc["outcome"], "reject")
        self.assertEqual((doc["findings"]["waived"], doc["findings"]["unwaived_blocking"]), (1, 1))
        # DO_NOT_INSTALL: every finding of that stage must be covered
        both = [{"stage": "skillspector", "rule_id": "E12", "file": "SKILL.md", "line": n} for n in (3, 7)]
        s = scan(ss=[issue(), issue(line=7)], rec="DO_NOT_INSTALL")
        self.assertEqual(run(s, waivers=waiver()).get("outcome"), "reject")
        self.assertEqual(run(s, waivers=waiver(both)).get("outcome"), "review_detailed")

    def test_waivers_that_must_not_work(self):
        key = {"stage": "skillspector", "rule_id": "E12", "file": "SKILL.md", "line": 3}
        cases = [
            ("forged for another hash", waiver(content_hash=H2), "other_hash"),
            ("expired", waiver(created="2026-09-10T00:00:00Z", expires="2026-12-02T12:00:00Z"), "expired"),
            ("expired, with offset", waiver(expires="2026-12-02T13:59:00+02:00"), "expired"),
            ("created in the future", waiver(created="2026-12-03T00:00:00Z"), "not_yet_valid"),
            ("longer than 90 days", waiver(expires="2027-03-02T00:00:01Z"), "invalid_period"),
            ("expires before created", waiver(expires="2026-11-30T00:00:00Z"), "invalid_period"),
            ("date not RFC3339", waiver(expires="2027-01-15"), "invalid"),
            ("impossible date", waiver(expires="2026-13-40T00:00:00Z"), "invalid"),
            ("empty reason", waiver(reason="   "), "invalid"),
            ("reason too long", waiver(reason="x" * 501), "invalid"),
            ("reason with control characters", waiver(reason="ok\nline two"), "invalid"),
            ("reason with a bidi override", waiver(reason="ok ‮ hidden"), "invalid"),
            ("no reviewer", waiver(reviewer=""), "invalid"),
            ("extra field", waiver(outcome="review_light"), "invalid"),
            ("wildcard rule", waiver([dict(key, rule_id="*")]), "invalid"),
            ("unknown stage", waiver([dict(key, stage="all")]), "invalid"),
            ("line bool", waiver([dict(key, line=True)]), "invalid"),
            ("no findings listed", {"version": 1, "waivers": [dict(waiver()["waivers"][0], findings=[])]}, "invalid"),
            ("entry not an object", {"version": 1, "waivers": ["x"]}, "invalid"),
        ]
        for name, w, cause in cases:
            with self.subTest(name):
                doc = run(scan(ss=[CRIT]), waivers=w)
                self.assertEqual(doc["outcome"], "reject")
                self.assertIn("blocking_finding", doc["reasons"])
                self.assertEqual(doc["waivers"], {"applied": [], "ignored": {cause: 1}})
        for name, w in [("other line", waiver([dict(key, line=4)])), ("other file", waiver([dict(key, file="a.md")])),
                        ("other stage", waiver([dict(key, stage="llm", rule_id="E12")])),
                        ("other rule", waiver([dict(key, rule_id="E13")]))]:
            with self.subTest(name):
                self.assertEqual(run(scan(ss=[CRIT]), waivers=w)["outcome"], "reject")

    def test_waiver_never_overrides_hard_rejects(self):
        w = waiver()
        cases = [
            ("incomplete scan", scan(ss=[CRIT], complete=False), None, "incomplete_scan"),
            ("incomplete stage", edit(scan(ss=[CRIT]), "skillshare", complete=False), None, "incomplete_scan"),
            ("hash mismatch", scan(ss=[CRIT]), report(content_hash={"skills/build": H2}), "hash_mismatch"),
            ("license", scan(ss=[CRIT]), report(license="Proprietary"), "license_not_allowed"),
            ("license review", scan(ss=[CRIT]), report(license_review=[]), "license_review"),
            ("unknown severity", scan(ss=[issue(sev="?")]), None, "unknown_finding"),
            ("verdict without findings", scan(rec="DO_NOT_INSTALL"), None, "blocking_verdict"),
        ]
        for name, s, r, code in cases:
            with self.subTest(name):
                doc = run(s, r, waivers=w)
                self.assertEqual(doc["outcome"], "reject")
                self.assertIn(code, doc["reasons"])
        # a waiver for a finding that does not block changes nothing
        doc = run(scan(ss=[issue(sev="LOW")]), waivers=w)
        self.assertEqual((doc["outcome"], doc["reasons"], doc["waivers"]["applied"]),
                         ("review_detailed", ["has_findings"], []))

    def test_schema_agrees_with_the_code(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("jsonschema >= 4 required")
        with open(os.path.join(HERE, "..", "schemas", "waivers.schema.json"), encoding="utf-8") as f:
            v = Draft202012Validator(json.load(f))
        Draft202012Validator.check_schema(v.schema)
        self.assertTrue(v.is_valid(waiver()))
        key = {"stage": "skillspector", "rule_id": "E12", "file": None, "line": None}
        self.assertTrue(v.is_valid(waiver([key])))
        for name, w in [("extra field", waiver(approved=True)), ("empty reason", waiver(reason="  ")),
                        ("long reason", waiver(reason="x" * 501)), ("newline", waiver(reason="a\nb")),
                        ("bad hash", waiver(content_hash="*")), ("bad date", waiver(expires="tomorrow")),
                        ("wildcard", waiver([dict(key, rule_id="*")])), ("line bool", waiver([dict(key, line=True)])),
                        ("version", dict(waiver(), version=2))]:
            with self.subTest(name):
                self.assertFalse(v.is_valid(w))


class TestSkillInspection(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="hdk-decide-")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def skill(self, front, script=False):
        root = tempfile.mkdtemp(dir=self.d)
        with open(os.path.join(root, "SKILL.md"), "w") as f:
            f.write(front)
        if script:
            os.mkdir(os.path.join(root, "scripts"))
            with open(os.path.join(root, "scripts", "run.sh"), "w") as f:
                f.write("#!/bin/sh\n")
        return root

    def test_allowed_tools(self):
        fm = "---\nname: s\ndescription: d\n%s---\nbody\n"
        cases = [
            ("no key, no scripts", fm % "", False, "restricted"),
            ("no key, scripts", fm % "", True, "broad"),
            ("read only, no scripts", fm % "allowed-tools: Read, Grep\n", False, "restricted"),
            ("scoped shell, no scripts", fm % "allowed-tools: Read, Bash(git status:*)\n", False, "broad"),
            # RT1-02: a script runs code whatever allowed-tools says
            ("read only + script", fm % "allowed-tools: Read, Grep\n", True, "broad"),
            ("scoped shell + script", fm % "allowed-tools: Read, Bash(git status:*)\n", True, "broad"),
            ("bare Bash", fm % "allowed-tools: Read, Bash\n", False, "broad"),
            ("Bash(*)", fm % "allowed-tools: Bash(*)\n", False, "broad"),
            ("Bash(*:*) quoted", fm % 'allowed-tools: "Bash(*:*)"\n', False, "broad"),
            ("shell through sh", fm % "allowed-tools: Bash(sh -c:*)\n", False, "broad"),
            ("yaml list", fm % "allowed-tools:\n  - Read\n  - Bash\n", False, "broad"),
            ("yaml list, scoped", fm % "allowed-tools:\n  - Read\n  - Bash(ls:*)\n", False, "broad"),
            ("yaml list, read only", fm % "allowed-tools:\n  - Read\n  - Grep\n", False, "restricted"),
            ("star", fm % "allowed-tools: '*'\n", False, "broad"),
            ("empty value", fm % "allowed-tools:\n", False, "broad"),
            ("duplicate key", fm % "allowed-tools: Read\nallowed-tools: Bash\n", False, "broad"),
            ("unbalanced", fm % "allowed-tools: Bash(*\n", False, "broad"),
            ("no front matter", "just text\n", False, "broad"),
            ("front matter not closed", "---\nname: s\n", False, "broad"),
        ]
        for name, text, script, want in cases:
            with self.subTest(name):
                got = d.inspect_skill(self.skill(text, script))
                self.assertEqual(got["allowed_tools"], want)
                self.assertRegex(got["skill_hash"], r"^sha256-tree-v1:[0-9a-f]{64}$")

    def test_missing_folder_is_an_input_error(self):
        with self.assertRaises(d.DecideError):
            d.inspect_skill(os.path.join(self.d, "nope"))

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = d.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def put(self, name, obj):
        p = os.path.join(self.d, name)
        with open(p, "w") as f:
            f.write(obj if isinstance(obj, str) else json.dumps(obj))
        return p

    @unittest.skipUnless(_HAS_JSONSCHEMA_4, "jsonschema >= 4 required (CI pins it)")
    def test_cli(self):
        skill = self.skill("---\nname: s\ndescription: d\nallowed-tools: Read\n---\n")
        h = d.ch.tree_hash(skill)
        s = self.put("scan.json", scan(ss=[CRIT], content_hash=h))
        r = self.put("report.json", report(content_hash={"skills/build": h}))
        base = (s, r, "--source-id", "docker", "--now", "2026-12-02T12:00:00Z")
        rc, out, err = self.cli(*base, "--skill-dir", skill)
        self.assertEqual((rc, err), (0, ""))                 # exit 0 even for a reject
        self.assertEqual(json.loads(out)["outcome"], "reject")
        self.assertEqual(out, self.cli(*base, "--skill-dir", skill)[1])
        # waivers: JSON and YAML (unquoted timestamps stay strings), written to --out
        w = waiver(content_hash=h)
        y = ("version: 1\nwaivers:\n  - content_hash: '%s'\n    reviewer: bora\n    reason: example only\n"
             "    created: 2026-12-01T00:00:00Z\n    expires: 2027-01-15T00:00:00Z\n    findings:\n"
             "      - {stage: skillspector, rule_id: E12, file: SKILL.md, line: 3}\n" % h)
        for wf in (self.put("w.json", w), self.put("w.yaml", y)):
            dest = os.path.join(self.d, "decision.json")
            rc, out, err = self.cli(*base, "--skill-dir", skill, "--waivers", wf, "--out", dest)
            self.assertEqual((rc, out, err), (0, "", ""))
            with open(dest) as f:
                doc = json.load(f)
            self.assertEqual((doc["outcome"], doc["flags"]["allowed_tools"]), ("review_detailed", "restricted"))
            self.assertEqual(len(doc["waivers"]["applied"]), 1)
        # without --skill-dir the capability is unknown; an undeclared prod_write counts as true (RT1-02)
        clean = self.put("clean.json", scan(content_hash=h))
        doc = json.loads(self.cli(clean, *base[1:], "--prod-write", "false")[1])
        self.assertEqual((doc["outcome"], doc["reasons"]), ("review_detailed", ["capability_unknown", "rich_content"]))
        doc = json.loads(self.cli(clean, *base[1:], "--skill-dir", skill, "--prod-write", "false")[1])
        self.assertEqual(doc["outcome"], "review_light")
        for flag in ([], ["--prod-write", "true"]):
            doc = json.loads(self.cli(clean, *base[1:], "--skill-dir", skill, *flag)[1])
            self.assertEqual((doc["outcome"], doc["flags"]["requires_hardware_approval"]), ("review_detailed", True))
        # the folder is not the one that was scanned
        other = self.skill("---\nname: other\ndescription: d\n---\n")
        self.assertIn("hash_mismatch", json.loads(self.cli(clean, *base[1:], "--skill-dir", other)[1])["reasons"])

    def test_cli_input_errors_are_sanitized(self):
        s, r = self.put("scan.json", scan()), self.put("report.json", report())
        bad = [
            ("missing file", (os.path.join(self.d, "nope.json"), r, "--source-id", "docker")),
            ("not JSON", (self.put("x.json", "{\x1b[31m"), r, "--source-id", "docker")),
            ("NaN", (self.put("nan.json", '{"pipeline": NaN}'), r, "--source-id", "docker")),
            ("duplicate key", (self.put("dup.json", '{"complete": false, "complete": true}'), r, "--source-id",
                               "docker")),
            ("other source id", (s, r, "--source-id", "other")),
            ("bad --now", (s, r, "--source-id", "docker", "--now", "yesterday")),
            ("waivers break the schema", (s, r, "--source-id", "docker", "--waivers",
                                          self.put("w.json", waiver(approved=True)))),
            ("waivers not YAML", (s, r, "--source-id", "docker", "--waivers", self.put("w.yml", "a: [1\n"))),
            ("policy invalid", (s, r, "--source-id", "docker", "--policy",
                                self.put("p.json", dict(POLICY, require_llm="yes")))),
            ("skill folder missing", (s, r, "--source-id", "docker", "--skill-dir", os.path.join(self.d, "nope"))),
        ]
        for name, args in bad:
            with self.subTest(name):
                rc, out, err = self.cli(*args)
                self.assertEqual((rc, out), (1, ""))
                self.assertTrue(err.startswith("decide: "))
                self.assertEqual(err.count("\n"), 1)
                self.assertNotIn("Traceback", err)
                self.assertNotIn("\x1b", err)

    def test_shipped_policy(self):
        policy = d.load_json(os.path.join(HERE, "..", "scripts", "policy.json"), "policy file")
        self.assertIs(policy["require_llm"], True)            # RT1-09
        self.assertEqual(policy["max_waiver_days"], 90)
        self.assertEqual(run(policy=policy)["outcome"], "review_light")


class TestPartialAnalysis(unittest.TestCase):
    """Decision B (2026-12-03): text files skillshare skips go to detailed review, never light."""

    def partial(self, files, **kw):
        s = scan(**kw)
        s["stages"]["skillshare"]["unanalyzed_files"] = files
        return s

    def test_detailed_review_with_files_listed(self):
        doc = run(self.partial(["examples/main.tf", "examples/d.csv"]))
        self.assertEqual(doc["outcome"], "review_detailed")
        self.assertIn("partial_analysis", doc["reasons"])
        self.assertEqual(doc["stages"]["skillshare"]["unanalyzed_files"], ["examples/d.csv", "examples/main.tf"])

    def test_empty_list_is_plain_complete(self):
        self.assertEqual(run(self.partial([]))["outcome"], "review_light")

    def test_llm_stage_required_whatever_the_policy(self):
        doc = run(self.partial(["main.tf"], llm="no"))   # POLICY here has require_llm false
        self.assertEqual(doc["outcome"], "reject")
        self.assertIn("llm_required", doc["reasons"])

    def test_bad_lists_are_invalid(self):
        for bad in ("main.tf", ["../x.tf"], [1], ["a.tf", "a.tf"], ["f%d.tf" % i for i in range(51)]):
            with self.subTest(bad=bad):
                doc = run(self.partial(bad))
                self.assertEqual(doc["outcome"], "reject")
                self.assertIn("invalid_scan", doc["reasons"])


if __name__ == "__main__":
    unittest.main()


class TestBroadToolPermissions(unittest.TestCase):
    """Opus review: a Bash permission for an interpreter or remote exec is as broad as Bash(*)."""

    def tools(self, value):
        tmp = tempfile.mkdtemp(prefix="hdk-tools-")
        try:
            with open(os.path.join(tmp, "SKILL.md"), "w") as f:
                f.write(f"---\nname: x\ndescription: y\nallowed-tools: {value}\n---\nbody\n")
            return d.inspect_skill(tmp)["allowed_tools"]
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_interpreters_and_remote_exec_are_broad(self):
        for v in ("Bash(python3:*)", "Bash(node:*)", "Bash(ssh:*)", "Bash(kubectl exec:*)", "Bash(curl:*)",
                  "Bash(docker:*)", "Bash(npx:*)", "Bash(env:*)", "Bash", "Bash(*)"):
            self.assertEqual(self.tools(v), "broad", v)

    def test_read_only_tools_stay_restricted(self):
        self.assertEqual(self.tools("Read, Grep, Glob, LS"), "restricted")

    def test_no_bash_grant_is_read_only(self):
        # RT1 review: git show --output=, kubectl --kubeconfig exec plugins, terraform external data
        for v in ("Bash(kubectl get:*)", "Bash(git show:*)", "Bash(git status:*)", "Bash(terraform plan:*)",
                  "Bash(ls:*)", "Read, Bash(git log)"):
            self.assertEqual(self.tools(v), "broad", v)
