# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for S7: pinned read-only MCP definitions, first-party runbook skills, and bootstrap.sh."""
import glob
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))

import decide  # noqa: E402

WRITE_PREFIXES = ("create_", "delete_", "update_", "merge_", "push_", "trigger_", "resolve_", "rerun_")


class TestMcpDefinitions(unittest.TestCase):
    def test_mcp_configs_are_readonly_and_use_secrets_wrapper(self):
        files = sorted(glob.glob(os.path.join(REPO, "mcp", "*.json")))
        self.assertGreaterEqual(len(files), 2)
        for path in files:
            with self.subTest(path=os.path.basename(path)):
                with open(path, encoding="utf-8") as f:
                    doc = json.load(f)
                self.assertEqual(doc["scope"], "ro")
                self.assertIn("scripts/secrets", doc["command"])
                self.assertIn("exec", doc["args"])
                self.assertIn("--read-only", doc["args"])
                allowed = doc["allowed_tools"]
                self.assertGreater(len(allowed), 0)
                for tool in allowed:
                    self.assertFalse(tool.startswith(WRITE_PREFIXES), f"write tool in allowlist: {tool}")


class TestRunbookSkills(unittest.TestCase):
    def test_first_party_runbooks_are_restricted_and_valid(self):
        expected = {"deploy-check", "log-triage", "incident", "backup-verify", "rollback"}
        found = set()
        for skill_md in sorted(glob.glob(os.path.join(REPO, "skills", "*", "SKILL.md"))):
            skill_dir = os.path.dirname(skill_md)
            name = os.path.basename(skill_dir)
            found.add(name)
            with self.subTest(skill=name):
                info = decide.inspect_skill(skill_dir)
                self.assertEqual(info["allowed_tools"], "restricted")
                self.assertFalse(info.get("has_scripts", False))
                self.assertEqual(info.get("hidden_content", []), [])
        self.assertTrue(expected <= found, f"missing runbooks: {expected - found}")


class TestBootstrapScript(unittest.TestCase):
    def test_bootstrap_shell_syntax(self):
        r = subprocess.run(["bash", "-n", os.path.join(REPO, "scripts", "bootstrap.sh")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
