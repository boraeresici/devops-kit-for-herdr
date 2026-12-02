# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/ci/scan_fetched.py: paths come only from validated fetch.json fields."""
import json
import os
import shutil
import sys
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


if __name__ == "__main__":
    unittest.main()
