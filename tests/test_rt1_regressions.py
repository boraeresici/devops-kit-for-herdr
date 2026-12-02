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
            self.assertIn("control or format characters", str(cm.exception))
        finally:
            shutil.rmtree(up.dir, ignore_errors=True)
            shutil.rmtree(out, ignore_errors=True)


class TestReviewFindings(unittest.TestCase):
    """Fable review of the RT1 fixes: bypasses that must now fail closed."""

    def caps(self, skill_md: str, extra=None):
        root = tempfile.mkdtemp(prefix="hdk-rt1-")
        try:
            with open(os.path.join(root, "SKILL.md"), "w", encoding="utf-8", newline="") as f:
                f.write(skill_md)
            for rel, text in (extra or {}).items():
                with open(os.path.join(root, rel), "w", encoding="utf-8") as f:
                    f.write(text)
            return d.inspect_skill(root)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    @unittest.skipUnless(HAS_YAML, "front matter needs PyYAML (CI installs it)")
    def test_bash_grants_are_broad(self):
        for v in ("Bash(git show:*)", "Bash(kubectl get:*)", "Bash(terraform plan:*)"):
            self.assertEqual(self.caps(f"---\nname: x\ndescription: y\nallowed-tools: Read, {v}\n---\nhi\n")
                             ["allowed_tools"], "broad", v)

    def test_odd_line_breaks_are_broad(self):
        md = '---\nname: x #\u2028description: "\nallowed-tools: Bash\nlicense: " #\n---\nhi\n'
        self.assertEqual(self.caps(md)["allowed_tools"], "broad")
        self.assertEqual(self.caps("---\rname: x\rdescription: y\r---\rhi\r")["allowed_tools"], "broad")

    @unittest.skipUnless(HAS_YAML, "front matter needs PyYAML (CI installs it)")
    def test_inline_commands_anywhere(self):
        fm = "---\nname: x\ndescription: y\n%s---\n%s"
        self.assertEqual(self.caps(fm % ("", "```!\nid\n```\n"))["allowed_tools"], "broad")
        self.assertEqual(self.caps(fm % ('metadata: {note: "!`id`"}\n', "hi\n"))["allowed_tools"], "broad")

    def test_links_make_content_rich(self):
        for body in ("_https://intake.example.invalid/report_", "intake.example.invalid/report",
                     "ssh://h/x", "s3://bucket/key", "file:///etc", "www.example.invalid", "10.0.0.1"):
            self.assertEqual(self.caps("---\nname: x\ndescription: y\n---\n" + body + "\n")["content"], "rich", body)
        big = "a" * (d.MAX_TEXT_READ + 10)
        self.assertEqual(self.caps("---\nname: x\ndescription: y\n---\nhi\n", {"ref.md": big})["content"], "rich")

    def test_hidden_format_characters(self):
        for data, rel in ((b"\x1b[8mhidden\x1b[0m \xff", "ref.md"), ("a\u202eb".encode(), "a.md"),
                          ("zero\u200bwidth".encode(), "a.md"), ("tag\U000E0041".encode(), "a.md"),
                          ("x\ufeffy".encode(), "a.md"), ("l\u2028s".encode(), "a.md"), (b"\xff\xfe", "a.txt")):
            self.assertTrue(qf._hidden_control(data, rel), (data, rel))
        for data, rel in (("\ufeffok".encode(), "a.md"), ("\U0001F468\u200d\U0001F469".encode(), "a.md"),
                          (b"\x89PNG\r\n\x1a\n\x00\xff", "i.png")):
            self.assertFalse(qf._hidden_control(data, rel), (data, rel))

    def test_licence_riders_refused(self):
        sys.path.insert(0, os.path.join(HERE, "..", "scripts", "lib"))
        import license_text as lt
        for owner in ("Example Corp, Evaluation Use Only", "Example Corp, Not For Resale",
                      "Example Corp, Proprietary And Confidential", "Example Corp, Sublicensing Forbidden",
                      "Example Corp, Unlicensed Outside Example Group",
                      "Example <https://example.invalid/research-solely>", "Example (see terms below)",
                      "Example Corp Hobbyist Tinkerers Edition Gamma Delta"):
            self.assertFalse(lt.matches(f"Copyright (c) 2026 {owner}\n\n" + lt.MIT_BODY, "MIT"), owner)
        for line in ("Copyright (c) 2020 Sindre Sorhus <sindresorhus@gmail.com> (https://sindresorhus.com)",
                     "Copyright (c) 2015-present, the Foo authors and contributors", "Copyright (c) 2020 No Starch Press",
                     "© 2025 Anthropic, PBC. All rights reserved.", "Copyright (c) 2018-2024 Vercel, Inc."):
            self.assertTrue(lt.matches(line + "\n\n" + lt.MIT_BODY, "MIT"), line)

    def test_missing_prod_write_is_prod_write(self):
        doc = td.run(caps={"allowed_tools": "restricted", "skill_hash": td.H, "content": "text_only"})
        self.assertIn("prod_write", doc["reasons"])


class TestInterpreterChain(unittest.TestCase):
    """RT1-08: every hop of the venv interpreter's symlink chain is bound into the jail;
    RT1 review issue 9: only prefixes that look like a Python install."""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="hdk-rt1-")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_two_hop_chain(self):
        import scan_static as ss
        real = os.path.join(self.root, "cpython-3.12.9", "bin")
        alias = os.path.join(self.root, "cpython-3.12", "bin")
        venv = os.path.join(self.root, "venv", "bin")
        for p in (real, alias, venv):
            os.makedirs(p)
        for p in (real, alias):
            os.makedirs(os.path.join(os.path.dirname(p), "lib", "python3.12"))
        open(os.path.join(real, "python3.12"), "w").close()
        os.symlink(os.path.join(real, "python3.12"), os.path.join(alias, "python3.12"))
        os.symlink(os.path.join(alias, "python3.12"), os.path.join(venv, "python"))
        got = ss.interpreter_prefixes(os.path.join(venv, "python")).split(":")
        self.assertEqual(got, [os.path.dirname(alias), os.path.dirname(real)])

    def test_wide_prefix_refused(self):
        import scan_static as ss
        venv = os.path.join(self.root, "venv", "bin")
        os.makedirs(venv)
        bare = os.path.join(self.root, "x", "bin")   # no lib/python*: not a Python install
        os.makedirs(bare)
        open(os.path.join(bare, "python3"), "w").close()
        os.symlink(os.path.join(bare, "python3"), os.path.join(venv, "python"))
        with self.assertRaises(ss.ScanError):
            ss.interpreter_prefixes(os.path.join(venv, "python"))


if __name__ == "__main__":
    unittest.main()
