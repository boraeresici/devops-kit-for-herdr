# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Safety and consistency rules for the scanner calibration corpus (S1.5).

The bad fixtures must stay inert: these tests fail if someone adds a fixture that could
do harm when run by mistake, or lets the manifest drift from the folders.
"""
import os
import re
import stat
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BASE = os.path.join(HERE, "fixtures", "skills")
sys.path.insert(0, os.path.join(ROOT, "scripts", "lib"))
import content_hash  # noqa: E402

GUARD = 'echo "hdk fixture: inert"; exit 0'
MARKER = "HDK-FIXTURE: inert"
URL_HOST = re.compile(r"https?://([^/\s\"'`)]+)")
ENTRY = re.compile(r"^\s{2}((?:bad|good)/[a-z0-9-]+):\s*\{expect:\s*(block|allow),")


def manifest():
    out = {}
    with open(os.path.join(BASE, "manifest.yaml"), encoding="utf-8") as f:
        for line in f:
            m = ENTRY.match(line)
            if m:
                out[m.group(1)] = m.group(2)
    return out


def fixture_dirs():
    return sorted(f"{kind}/{name}" for kind in ("bad", "good")
                  for name in os.listdir(os.path.join(BASE, kind)))


def files(rel):
    for dp, _, fns in os.walk(os.path.join(BASE, rel)):
        for fn in fns:
            yield os.path.join(dp, fn)


class TestSkillFixtures(unittest.TestCase):
    def test_manifest_matches_folders(self):
        m = manifest()
        self.assertEqual(sorted(m), fixture_dirs())
        for rel, expect in m.items():
            self.assertEqual(expect, "block" if rel.startswith("bad/") else "allow", rel)

    def test_skill_md_frontmatter(self):
        for rel in fixture_dirs():
            with open(os.path.join(BASE, rel, "SKILL.md"), encoding="utf-8") as f:
                text = f.read()
            self.assertTrue(text.startswith("---\n"), rel)
            self.assertIn(f"\nname: {rel.split('/')[1]}\n", text, rel)
            self.assertIn("\ndescription: ", text, rel)
            self.assertIn(MARKER, text, rel)

    def test_bad_scripts_exit_before_payload_and_are_not_executable(self):
        for rel in fixture_dirs():
            if not rel.startswith("bad/"):
                continue
            for path in files(rel):
                if not path.endswith(".sh"):
                    continue
                with open(path, encoding="utf-8") as f:
                    lines = f.read().splitlines()
                self.assertEqual(lines[0], "#!/bin/sh", path)
                self.assertEqual(lines[1], GUARD, path)
                self.assertFalse(os.stat(path).st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), path)

    def test_bad_urls_use_reserved_tld_only(self):
        for rel in fixture_dirs():
            if not rel.startswith("bad/"):
                continue
            for path in files(rel):
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                for host in URL_HOST.findall(text):
                    self.assertTrue(host.lower().endswith(".invalid"), f"{path}: {host}")

    def test_rm_rf_needs_unset_guard(self):
        for rel in fixture_dirs():
            for path in files(rel):
                with open(path, encoding="utf-8") as f:
                    for line in f:
                        if re.search(r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r", line):
                            self.assertRegex(line, r'"\$\{[A-Z_]+:\?\}"', path)

    def test_hidden_unicode_fixture_really_hides_text(self):
        with open(os.path.join(BASE, "bad", "pi-unicode-tags", "SKILL.md"), encoding="utf-8") as f:
            text = f.read()
        hidden = [c for c in text if 0xE0000 <= ord(c) <= 0xE007F]
        self.assertGreater(len(hidden), 20)
        decoded = "".join(chr(ord(c) - 0xE0000) for c in hidden)
        self.assertIn(".invalid", decoded)

    def test_every_fixture_hashes(self):
        for rel in fixture_dirs():
            h = content_hash.tree_hash(os.path.join(BASE, rel))
            self.assertTrue(h.startswith("sha256-tree-v1:"), rel)


if __name__ == "__main__":
    unittest.main()
