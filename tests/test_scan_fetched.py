# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/ci/scan_fetched.py: paths come only from validated fetch.json fields."""
import json
import os
import shutil
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts", "ci"))
import scan_fetched as sf  # noqa: E402

C = "a" * 40


class TestScanFetched(unittest.TestCase):
    def setUp(self):
        self.out = tempfile.mkdtemp(prefix="hdk-sf-")
        os.makedirs(os.path.join(self.out, "q", "demo", C, "skills", "ok"))

    def tearDown(self):
        shutil.rmtree(self.out, ignore_errors=True)

    def write(self, rep):
        with open(os.path.join(self.out, "fetch.json"), "w") as f:
            json.dump(rep, f)

    def test_rebuilds_paths_from_validated_fields(self):
        self.write({"id": "demo", "commit": C, "dest": "/etc", "content_hash": {"skills/ok": "x"}})
        [(i, path, skill)] = sf.skills(self.out)
        self.assertEqual((i, path), (0, "skills/ok"))
        self.assertEqual(skill, os.path.realpath(os.path.join(self.out, "q", "demo", C, "skills", "ok")))

    def test_rejects_hostile_reports(self):
        for rep in ({"id": "../x", "commit": C, "content_hash": {"skills/ok": "x"}},
                    {"id": "demo", "commit": "zz", "content_hash": {"skills/ok": "x"}},
                    {"id": "demo", "commit": C, "content_hash": {"../../etc": "x"}},
                    {"id": "demo", "commit": C, "content_hash": {"skills/missing": "x"}},
                    {"id": "demo", "commit": C, "content_hash": {}}, ["not", "a", "dict"]):
            self.write(rep)
            with self.assertRaises(sf.Fail, msg=str(rep)):
                sf.skills(self.out)
        os.remove(os.path.join(self.out, "fetch.json"))
        with self.assertRaises(sf.Fail):
            sf.skills(self.out)

    def test_symlink_out_of_quarantine_refused(self):
        os.symlink("/etc", os.path.join(self.out, "q", "demo", C, "skills", "evil"))
        self.write({"id": "demo", "commit": C, "content_hash": {"skills/evil": "x"}})
        with self.assertRaises(sf.Fail):
            sf.skills(self.out)


class TestDeclaredProdWrite(unittest.TestCase):
    def test_only_explicit_false_counts(self):
        d = tempfile.mkdtemp(prefix="hdk-pw-")
        try:
            p = os.path.join(d, "sources.yaml")
            for body, want in (("sources: [{id: demo, prod_write: false}]", "false"),
                               ("sources: [{id: demo, prod_write: true}]", "true"),
                               ("sources: [{id: demo}]", "true"),
                               ("sources: [{id: other, prod_write: false}]", "true"),
                               ("sources: [{id: demo, prod_write: 'false'}]", "true"),
                               ("not: [valid", "true")):
                with open(p, "w") as f:
                    f.write(body + "\n")
                self.assertEqual(sf.declared_prod_write(p, "demo"), want, body)
            self.assertEqual(sf.declared_prod_write(os.path.join(d, "missing.yaml"), "demo"), "true")
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestPackUnpack(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="hdk-pu-")
        self.src = os.path.join(self.d, "src")
        skill = os.path.join(self.src, "q", "demo", C, "skills", "ok")
        os.makedirs(os.path.join(skill, "scripts"))
        with open(os.path.join(self.src, "fetch.json"), "w") as f:
            json.dump({"id": "demo", "commit": C, "content_hash": {"skills/ok": "x"}}, f)
        with open(os.path.join(skill, "SKILL.md"), "w") as f:
            f.write("x")
        with open(os.path.join(skill, ".hidden"), "w") as f:
            f.write("h")
        run = os.path.join(skill, "scripts", "run.sh")
        with open(run, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(run, 0o700)
        self.tar = os.path.join(self.d, "fetch.tar")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_roundtrip_keeps_modes_and_hidden_files(self):
        sys.path.insert(0, os.path.join(HERE, "..", "scripts", "lib"))
        import content_hash as ch
        sf.pack(self.src, self.tar)
        dst = os.path.join(self.d, "dst")
        sf.unpack(dst, self.tar)
        rel = os.path.join("q", "demo", C, "skills", "ok")
        self.assertEqual(ch.tree_hash(os.path.join(self.src, rel)), ch.tree_hash(os.path.join(dst, rel)))
        self.assertEqual(len(sf.skills(dst)), 1)
        with self.assertRaises(sf.Fail):
            sf.unpack(dst, self.tar)  # never over an existing result

    def test_unpack_refuses_links_and_odd_names(self):
        import io
        import tarfile
        for kind in ("symlink", "hardlink", "abs", "dotdot", "extra"):
            with tarfile.open(self.tar, "w") as tf:
                ti = tarfile.TarInfo({"abs": "/etc/x", "dotdot": "q/../../x", "extra": "evil.sh"}.get(kind, "q/x"))
                if kind == "symlink":
                    ti.type, ti.linkname = tarfile.SYMTYPE, "/etc/passwd"
                elif kind == "hardlink":
                    ti.type, ti.linkname = tarfile.LNKTYPE, "fetch.json"
                tf.addfile(ti, io.BytesIO(b""))
            with self.assertRaises(sf.Fail, msg=kind):
                sf.unpack(os.path.join(self.d, "dst-" + kind), self.tar)

    def test_link_inside_quarantine_refused(self):
        os.symlink("/etc", os.path.join(self.src, "q", "demo", C, "skills", "ok", "evil"))
        with self.assertRaises(sf.Fail):
            sf.skills(self.src)

    def test_too_many_skills(self):
        with open(os.path.join(self.src, "fetch.json"), "w") as f:
            json.dump({"id": "demo", "commit": C, "content_hash": {f"skills/s{i}": "x" for i in range(sf.MAX_SKILLS + 1)}}, f)
        with self.assertRaises(sf.Fail):
            sf.skills(self.src)


class TestSeal(unittest.TestCase):
    """Scan results leave CI only encrypted to the maintainer (age); a fake age records the call."""

    def test_seal_packs_only_result_files(self):
        tmp = tempfile.mkdtemp(prefix="hdk-seal-")
        try:
            out = os.path.join(tmp, "out")
            os.makedirs(os.path.join(out, "q"))
            for n in ("fetch.json", "scan-0.json", "decision-0.json", "other.txt"):
                with open(os.path.join(out, n), "w") as f:
                    f.write("{}")
            log = os.path.join(tmp, "age.log")
            fake = os.path.join(tmp, "age")
            with open(fake, "w") as f:
                f.write(f'#!/bin/sh\nprintf "%s\\n" "$@" > "{log}"\nwhile [ $# -gt 1 ]; do [ "$1" = -o ] && o=$2; shift; done\ncp "$1" "$o"\n')
            os.chmod(fake, 0o755)
            dest = os.path.join(tmp, "sealed.tar.age")
            self.assertEqual(sf.main([out, "seal", dest, "--age", fake]), 0)
            args = open(log).read().split()
            self.assertEqual(args[:3], ["--encrypt", "-R", os.path.join(sf.SCRIPTS, "ci", "maintainer.age.recipients")])
            with tarfile.open(dest) as tf:
                self.assertEqual(sorted(tf.getnames()), ["decision-0.json", "fetch.json", "scan-0.json"])
            empty = os.path.join(tmp, "empty")
            os.makedirs(empty)
            self.assertEqual(sf.main([empty, "seal", dest, "--age", fake]), 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_recipients_file_has_one_key(self):
        with open(os.path.join(sf.SCRIPTS, "ci", "maintainer.age.recipients")) as f:
            keys = [l for l in f.read().splitlines() if l and not l.startswith("#")]
        self.assertEqual(len(keys), 1)
        self.assertTrue(keys[0].startswith("age1"))


if __name__ == "__main__":
    unittest.main()
