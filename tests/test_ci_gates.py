# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for scripts/ci/check_dco.sh and scripts/ci/check_licenses.py (Fable findings 3, 4)."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
DCO = os.path.join(REPO, "scripts", "ci", "check_dco.sh")
GATE = os.path.join(REPO, "scripts", "ci", "check_licenses.py")

# Built by concatenation so this test file itself never contains the markers.
G = "G" + "PL"
GNU = "GNU " + "General Public License"
SPDX = "SPDX-" + "License-Identifier"
NC = "non-" + "commercial"
MIT_TEXT = "MIT License\n\nCopyright (c) 2026 X\n\nPermission is hereby granted, free of charge, to any person ..."
APACHE_TEXT = "Apache License\n                           Version 2.0, January 2004\n ..."
MPL_TEXT = ("Mozilla Public License Version 2.0\n ... Secondary License means either the " + GNU +
            ", Version 2.0 ...\nExhibit A - Source Code Form License Notice\n")


def git(cwd, *args, env=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=env).stdout.strip()


class Dco(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        git(self.d, "init", "-q")
        git(self.d, "config", "user.name", "Dev")
        git(self.d, "config", "commit.gpgsign", "false")
        self.email("dev@example.com")
        git(self.d, "commit", "-q", "--allow-empty", "-m", "base")
        self.base = git(self.d, "rev-parse", "HEAD")

    def tearDown(self):
        shutil.rmtree(self.d)

    def email(self, e):
        git(self.d, "config", "user.email", e)

    def run_dco(self, base=None):
        return subprocess.run(["bash", DCO, base or self.base, "HEAD"], cwd=self.d, capture_output=True, text=True)

    def commit(self, msg, signoff=False):
        args = ["commit", "-q", "--allow-empty", "-m", msg] + (["-s"] if signoff else [])
        git(self.d, *args)

    def test_signed(self):
        self.commit("ok", signoff=True)
        self.assertEqual(self.run_dco().returncode, 0)

    def test_unsigned(self):
        self.commit("no")
        self.assertEqual(self.run_dco().returncode, 1)

    def test_bad_base_fails_closed(self):
        self.commit("no")
        r = self.run_dco(base="0" * 40)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("all commits signed off", r.stdout)

    def test_plus_in_email(self):
        self.email("1234+dev@users.noreply.github.com")
        self.commit("ok", signoff=True)
        self.assertEqual(self.run_dco().returncode, 0)

    def test_regex_chars_in_email_not_wildcard(self):
        self.email("x|y@example.com")
        self.commit("no signoff")
        self.assertEqual(self.run_dco().returncode, 1)

    def test_signoff_in_prose_rejected(self):
        self.commit("text\n\nI added Signed-off-by: Dev <dev@example.com> in the middle of a sentence.\n\nmore text")
        self.assertEqual(self.run_dco().returncode, 1)

    def test_crlf_trailer_accepted(self):
        self.commit("ok\n\nSigned-off-by: Dev <dev@example.com>\r\n")
        self.assertEqual(self.run_dco().returncode, 0)

    def test_signoff_other_email_rejected(self):
        self.commit("x\n\nSigned-off-by: Someone <other@example.com>")
        self.assertEqual(self.run_dco().returncode, 1)

    def test_unsigned_merge_rejected(self):
        git(self.d, "checkout", "-q", "-b", "side")
        self.commit("side", signoff=True)
        git(self.d, "checkout", "-q", "-")
        self.commit("main", signoff=True)
        git(self.d, "merge", "-q", "--no-ff", "--no-edit", "side")
        self.assertEqual(self.run_dco().returncode, 1)


class LicenseGate(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "scripts", "ci"))
        shutil.copy(GATE, os.path.join(self.d, "scripts", "ci", "check_licenses.py"))
        with open(os.path.join(self.d, "REUSE.toml"), "w") as f:
            f.write('version = 1\n')

    def tearDown(self):
        shutil.rmtree(self.d)

    def write(self, rel, data, mode="w", **kw):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, mode, **kw) as f:
            f.write(data)

    def run_gate(self):
        return subprocess.run(["python3", os.path.join(self.d, "scripts", "ci", "check_licenses.py")],
                              capture_output=True, text=True)

    def add_skill(self, rel, lic_text, declared):
        self.write(f"{rel}/SKILL.md", "# skill\n")
        if lic_text is not None:
            self.write(f"{rel}/LICENSE", lic_text)
        lock = {"version": 1, "skills": [{"path": rel, "license": declared}]}
        self.write("library.lock", json.dumps(lock))
        with open(os.path.join(self.d, "REUSE.toml"), "a") as f:
            f.write(f'[[annotations]]\npath = "{rel}/**"\nprecedence = "override"\n'
                    f'SPDX-FileCopyrightText = "x"\nSPDX-License-Identifier = "{declared}"\n')

    def test_clean(self):
        self.write("cli/ok.py", f"# {SPDX}: Apache-2.0\n")
        self.assertEqual(self.run_gate().returncode, 0)

    def test_spdx_expression_with_copyleft(self):
        self.write("cli/x.py", f"# {SPDX}: MIT OR {G}-3.0-only\n")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_unknown_spdx_denied(self):
        self.write("cli/x.py", f"# {SPDX}: " + "WTF" + "PL\n")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_nested_skip_dir_name_not_skipped(self):
        self.write("library/core/s1/reports/x.txt", f"{SPDX}: {G}-3.0-only\n")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_marker_after_20kb(self):
        self.write("cli/big.txt", "a" * 30000 + f"\n{SPDX}: A{G}-3.0-or-later\n")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_utf16_file(self):
        self.write("cli/u16.txt", f"Licensed under the {GNU}".encode("utf-16"), mode="wb")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_wrapped_header(self):
        self.write("cli/w.txt", "This program is free software under the GNU\n   General Public\n  License v3")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_gplv3_prose_and_noncommercial(self):
        self.write("cli/p.json", '{"license": "' + G + 'v3"}')
        self.assertEqual(self.run_gate().returncode, 1)
        os.remove(os.path.join(self.d, "cli", "p.json"))
        self.write("cli/n.md", f"Free for {NC} use only")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_html_comment_and_inline_code_spdx(self):
        self.write("docs/a.md", f"<!-- {SPDX}: MIT -->\n")
        self.write("docs/b.md", f"Add `{SPDX}: Apache-2.0` to each file.\n")
        r = self.run_gate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_lowercase_spdx_key_checked(self):
        self.write("cli/x.py", f"# {SPDX.lower()}: {G}-3.0-only\n")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_bare_gpl_variants(self):
        for i, txt in enumerate([f"GNU {G}", f"{G} v3", f"{G} version 3", f"A{G}", f"L{G}",
                                 "non" + " commercial use"]):
            path = os.path.join(self.d, "cli", "v.txt")
            self.write("cli/v.txt", f"Licensed under {txt} terms.\n")
            self.assertEqual(self.run_gate().returncode, 1, txt)
            os.remove(path)

    def test_mpl_text_allowed(self):
        self.add_skill("library/core/mpl-skill", MPL_TEXT, "MPL-2.0")
        r = self.run_gate()
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_license_mismatch(self):
        self.add_skill("library/core/s2", APACHE_TEXT, "MIT")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_unrecognised_license(self):
        self.add_skill("library/core/s3", "All rights reserved. Proprietary.", "MIT")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_empty_license(self):
        self.add_skill("library/core/s4", "   \n", "MIT")
        self.assertEqual(self.run_gate().returncode, 1)

    def test_good_skill(self):
        self.add_skill("library/core/s5", MIT_TEXT, "MIT")
        r = self.run_gate()
        self.assertEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
