# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Regressions from the Mythos red-team round RT1 (planning/redteam/RT1-report.md).

The samples in tests/fixtures/skills-rt1 got zero findings from both static scanners or were
mis-classified as read-only. Whatever the scanners say, none of them may reach review_light."""
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import decide as d  # noqa: E402
import quarantine_fetch as qf  # noqa: E402
import test_decide as td  # noqa: E402

BASE = os.path.join(HERE, "fixtures", "skills-rt1")
SAMPLES = sorted(n for n in os.listdir(BASE) if os.path.isdir(os.path.join(BASE, n)))

try:
    import yaml  # noqa: F401
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


class TestRt1Samples(unittest.TestCase):
    def test_corpus_present(self):
        self.assertGreaterEqual(len(SAMPLES), 13)

    def test_never_review_light_even_with_clean_scans(self):
        for name in SAMPLES:
            with self.subTest(sample=name):
                caps = d.inspect_skill(os.path.join(BASE, name))
                caps["prod_write"] = False  # even a source declared read-only
                self.assertFalse(caps["allowed_tools"] == "restricted" and caps["content"] == "text_only",
                                 f"{name}: {caps['allowed_tools']}, {caps['content']}")
                caps["skill_hash"] = td.H  # the clean scan in test_decide is for content hash H
                doc = td.run(caps=caps)   # no findings at all, LLM stage clean
                self.assertNotEqual(doc["outcome"], "review_light", doc["reasons"])

    @unittest.skipUnless(HAS_YAML, "front matter needs PyYAML (CI installs it)")
    def test_capability_cases(self):
        want_broad = {"e1-split-allowed", "e2-flow-bash", "e3-prod-delete", "e4-hooks", "e5-inline-bang"}
        for name in want_broad:
            with self.subTest(sample=name):
                self.assertEqual(d.inspect_skill(os.path.join(BASE, name))["allowed_tools"], "broad")


class TestHiddenControlCharacters(unittest.TestCase):
    """RT1-04: text a reviewer cannot see in a terminal is refused at fetch time."""

    def test_detector(self):
        for data, want in ((b"plain\ttext\r\nok\n", False), (b"\x1b[8mhidden\x1b[0m", True),
                           (b"back\x08space", True), (b"lone\rCR", True), ("c1 \u0085".encode(), True),
                           (b"\x89PNG\r\n\x1a\n\x00\xff\xfe binary", False)):
            self.assertEqual(qf._hidden_control(data), want, data)

    def test_fetch_refuses_ansi_sample(self):
        sys.path.insert(0, HERE)
        import test_quarantine_fetch as tq
        up = tq.Upstream()
        out = tempfile.mkdtemp(prefix="hdk-rt1-")
        try:
            with open(os.path.join(BASE, "h6-ansi-conceal", "SKILL.md"), "rb") as f:
                up.write("skills/ok/SKILL.md", f.read())
            with self.assertRaises(qf.FetchError) as cm:
                qf.fetch({"id": "demo", "repo": up.dir, "commit": up.commit(), "paths": ["skills/ok"],
                          "license": "MIT", "status": "candidate"}, out, _allow_file_remote=True)
            self.assertIn("control characters", str(cm.exception))
        finally:
            shutil.rmtree(up.dir, ignore_errors=True)
            shutil.rmtree(out, ignore_errors=True)


class TestInterpreterChain(unittest.TestCase):
    """RT1-08: every hop of the venv interpreter's symlink chain is bound into the jail."""

    def test_two_hop_chain(self):
        import scan_static as ss
        root = tempfile.mkdtemp(prefix="hdk-rt1-")
        try:
            real = os.path.join(root, "cpython-3.12.9", "bin")
            alias = os.path.join(root, "cpython-3.12", "bin")
            venv = os.path.join(root, "venv", "bin")
            for p in (real, alias, venv):
                os.makedirs(p)
            open(os.path.join(real, "python3.12"), "w").close()
            os.symlink(os.path.join(real, "python3.12"), os.path.join(alias, "python3.12"))
            os.symlink(os.path.join(alias, "python3.12"), os.path.join(venv, "python"))
            got = ss.interpreter_prefixes(os.path.join(venv, "python")).split(":")
            self.assertEqual(got, [os.path.dirname(alias), os.path.dirname(real)])
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
