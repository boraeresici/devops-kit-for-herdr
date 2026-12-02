# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/ci/public_summary.py: nothing that identifies a finding is published."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts", "ci"))
import public_summary as ps  # noqa: E402

DOC = {
    "outcome": "reject", "approval_allowed": False, "source_id": "superpowers",
    "reasons": ["blocking_finding", "has_findings", "llm_stage_missing", "Bad Reason!"],
    "content_hash": "sha256-tree-v1:" + "a" * 64,
    "upstream": {"repo": "https://github.com/obra/superpowers", "commit": "b" * 40, "paths": ["skills/x"]},
    "stages": {"skillspector": {"status": "complete", "score": 86, "recommendation": "DO_NOT_INSTALL"},
               "skillshare": {"status": "complete", "score": 30, "label": "high"},
               "llm": {"status": "not_run"}, "semgrep": {"status": "not_run"}},
    "findings": {"total": 3, "unwaived_blocking": 2, "items": [
        {"stage": "skillspector", "rule_id": "SC2", "severity": "HIGH", "file": "scripts/setup.sh", "line": 3},
        {"stage": "skillspector", "rule_id": "LP3", "severity": "MEDIUM", "file": "SKILL.md", "line": 9},
        {"stage": "skillshare", "rule_id": "fetch-with-pipe-0", "severity": "HIGH", "file": "scripts/setup.sh",
         "line": 3}]},
    "waivers": {"applied": [{"digest": "c" * 64, "reviewer": "bora"}], "ignored": {}},
}


class TestPublicSummary(unittest.TestCase):
    def test_upstream_path_published(self):
        # RT1-09: the path is public in sources.yaml and tells skills of one source apart.
        s = ps.summarize(DOC)
        self.assertEqual(s["paths"], ["skills/x"])
        self.assertIn("`superpowers` / `skills/x`", ps.markdown(s))
        bad = json.loads(json.dumps(DOC)); bad["upstream"]["paths"] = ["../etc", "a/`b`", "ok/p"]
        self.assertEqual(ps.summarize(bad)["paths"], ["ok/p"])

    def test_no_finding_details_published(self):
        s = ps.summarize(DOC)
        text = json.dumps(s) + ps.markdown(s)
        for secret in ("SC2", "LP3", "fetch-with-pipe", "setup.sh", "SKILL.md", "obra/superpowers",
                       "bora", "Bad Reason"):
            self.assertNotIn(secret, text)
        self.assertEqual(s["stages"]["skillspector"]["findings"], {"HIGH": 1, "MEDIUM": 1})
        self.assertEqual(s["stages"]["skillshare"], {"status": "complete", "score": 30, "findings": {"HIGH": 1}})
        self.assertEqual(s["stages"]["llm"]["status"], "not_run")
        self.assertEqual((s["outcome"], s["findings_total"], s["unwaived_blocking"], s["waivers_applied"]),
                         ("reject", 3, 2, 1))
        self.assertEqual(s["reasons"], ["blocking_finding", "has_findings", "llm_stage_missing"])

    def test_garbage_rejected_or_neutralised(self):
        with self.assertRaises(ValueError):
            ps.summarize({"outcome": "approved"})
        odd = dict(DOC, source_id="../x", content_hash="evil", upstream={"commit": "zz"},
                   stages={"skillspector": {"status": "pwned", "score": True}})
        s = ps.summarize(odd)
        self.assertEqual((s["source_id"], s["content_hash"], s["upstream_commit"]), (None, None, None))
        self.assertEqual(s["stages"]["skillspector"]["status"], "not_run")
        self.assertNotIn("score", s["stages"]["skillspector"])


if __name__ == "__main__":
    unittest.main()
