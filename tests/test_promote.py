# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/promote.py (fail closed, atomic promotion into library/)."""
import contextlib
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
sys.path.insert(0, os.path.join(HERE, "..", "scripts", "lib"))
try:
    from jsonschema import Draft202012Validator  # noqa: F401
except ImportError:
    raise unittest.SkipTest("jsonschema >= 4 required")
import content_hash as ch  # noqa: E402
import promote as p  # noqa: E402

NOW = "2026-12-02T12:00:00Z"
COMMIT = "a" * 40
REPO = "https://github.com/acme/skills"
PATH = "skills/docker-build"
LOCK_BAD = "G" + "PL-3.0-only"   # built by concatenation for the license gate


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root = os.path.join(self.tmp, "repo")
        os.mkdir(self.root)
        os.mkdir(os.path.join(self.root, "LICENSES"))
        with open(os.path.join(self.root, "LICENSES", "MIT.txt"), "w") as f:
            f.write("MIT License\n")
        self.skill = os.path.join(self.tmp, "q", "acme", *PATH.split("/"))
        os.makedirs(os.path.join(self.skill, "scripts"))
        self.write("SKILL.md", "---\nname: docker-build\n---\nBuild images.\n")
        self.write("scripts/run.sh", "#!/bin/sh\necho hi\n", 0o755)
        self.write(".hidden", "x\n", 0o600)
        self.h = ch.tree_hash(self.skill)
        self.fetch = {"id": "docker", "repo": REPO, "commit": COMMIT, "license": "MIT",
                      "dest": os.path.join(self.tmp, "q", "acme"), "content_hash": {PATH: self.h},
                      "license_review": [{"file": "LICENSE", "copyright": ["Copyright (c) 2026 Acme | Inc"]}]}
        self.scan = {"pipeline": 1, "content_hash": self.h, "complete": True, "stages": {
            "skillspector": {"complete": True, "tool": {"name": "skillspector", "tag": "v2.13.7", "commit": "c" * 40, "mode": "static"}},
            "skillshare": {"complete": True, "tool": {"name": "skillshare", "tag": "v0.31.0", "mode": "audit"}},
            "llm": {"complete": True, "tool": {"name": "skillspector", "tag": "v2.13.7", "commit": "c" * 40, "mode": "llm",
                                               "provider": "anthropic", "model": "claude-sonnet-5-5"}}}}
        self.decision = {"outcome": "review_light", "approval_allowed": True, "source_id": "docker", "content_hash": self.h,
                         "upstream": {"repo": REPO, "commit": COMMIT, "paths": [PATH]}, "license": "MIT",
                         "policy_version": 1, "evaluated_at": NOW, "reasons": [],
                         "stages": {"llm": {"status": "complete", "findings": 0}},
                         "flags": {"prod_write": False, "requires_hardware_approval": False, "llm_stage_missing": False}}

    def write(self, rel, text, mode=0o644):
        f = os.path.join(self.skill, rel)
        with open(f, "w") as fh:
            fh.write(text)
        os.chmod(f, mode)

    def run_p(self, decision=None, scan=None, fetch=None, extra=(), **over):
        files = {}
        for n, d in (("decision", decision or self.decision), ("scan", scan or self.scan), ("fetch", fetch or self.fetch)):
            files[n] = os.path.join(self.tmp, n + ".json")
            with open(files[n], "w") as f:
                json.dump(d, f)
        args = {"reviewer": "bora", "prod-write": "no", "path": PATH, "source-id": "docker", "profile": "core"}
        args.update({k.replace("_", "-"): v for k, v in over.items()})
        argv = ["--decision", files["decision"], "--scan", files["scan"], "--fetch", files["fetch"],
                "--repo-root", self.root, "--now", NOW] + [x for k, v in args.items() for x in (f"--{k}", v)] + list(extra)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = p.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def assertRefused(self, *a, **kw):
        rc, out, err = self.run_p(*a, **kw)
        self.assertEqual(rc, 1, out + err)
        self.assertTrue(err.startswith("promote: ") and err.count("\n") == 1 and "Traceback" not in err, err)
        lib = os.path.join(self.root, "library")
        leftovers = [os.path.join(d, f) for d, _, fs in os.walk(lib) for f in fs] if os.path.isdir(lib) else []
        self.assertEqual(leftovers, [])
        self.assertFalse(os.path.exists(os.path.join(self.root, "library.lock")))
        return err

    def dest(self, *parts):
        return os.path.join(self.root, "library", "core", "docker-build", *parts)


class Happy(Base):
    def test_licence_text_required(self):
        os.unlink(os.path.join(self.root, "LICENSES", "MIT.txt"))
        rc, out, err = self.run_p()
        self.assertEqual(rc, 1)
        self.assertIn("LICENSES/MIT.txt", err)

    def test_review_notes(self):
        rc, out, err = self.run_p(notes="EA2 false positive; run on a clean work tree")
        self.assertEqual(rc, 0, err)
        lock = json.load(open(os.path.join(self.root, "library.lock")))
        self.assertEqual(lock["skills"][0]["review"]["notes"], "EA2 false positive; run on a clean work tree")
        _, v = p._schema()
        self.assertEqual(list(v.iter_errors(lock)), [])

    def test_review_notes_must_be_plain(self):
        rc, out, err = self.run_p(notes="line one\nline two")
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(os.path.join(self.root, "library.lock")))

    def test_promote_and_replace(self):
        rc, out, err = self.run_p()
        self.assertEqual((rc, err), (0, ""), out)
        self.assertIn("docker-build", out)
        self.assertEqual(ch.tree_hash(self.dest()), self.h)
        self.assertEqual(os.stat(self.dest("scripts", "run.sh")).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(self.dest(".hidden")).st_mode & 0o777, 0o644)
        raw = open(os.path.join(self.root, "library.lock")).read()
        lock = json.loads(raw)
        self.assertTrue(raw.endswith("\n"))
        self.assertEqual(lock["release"], "0.0.0")
        self.assertEqual(len(lock["skills"]), 1)
        e = lock["skills"][0]
        self.assertEqual((e["path"], e["review"], e["scan"]["llm"]), (
            "library/core/docker-build", {"reviewer": "bora", "reviewed_at": NOW, "prod_write": False},
            {"provider": "anthropic", "model": "claude-sonnet-5-5"}))
        _, v = p._schema()
        self.assertEqual(list(v.iter_errors(lock)), [])
        notes = open(os.path.join(self.root, "THIRD_PARTY_NOTICES.md")).read()
        self.assertIn("| library/core/docker-build | " + REPO + " | " + "a" * 12 + " | MIT | Copyright (c) 2026 Acme / Inc |", notes)
        reuse = open(os.path.join(self.root, "REUSE.toml")).read()
        self.assertIn(p.BEGIN, reuse)
        self.assertIn('path = "library/core/docker-build/**"', reuse)
        self.assertIn('precedence = "override"', reuse)
        self.assertIn('SPDX-License-Identifier = "MIT"', reuse)
        # second run without --replace fails and changes nothing
        before = open(os.path.join(self.root, "library.lock")).read()
        rc, _, err = self.run_p()
        self.assertEqual(rc, 1)
        self.assertEqual(open(os.path.join(self.root, "library.lock")).read(), before)
        # --replace keeps one entry and one row/annotation
        rc, _, err = self.run_p(extra=["--replace"])
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(len(json.load(open(os.path.join(self.root, "library.lock")))["skills"]), 1)
        self.assertEqual(open(os.path.join(self.root, "THIRD_PARTY_NOTICES.md")).read().count("library/core/docker-build"), 1)
        self.assertEqual(open(os.path.join(self.root, "REUSE.toml")).read().count("[[annotations]]"), 1)
        self.assertEqual(os.listdir(os.path.join(self.root, "library")), ["core"])

    def test_prod_write_acknowledged(self):
        d = copy.deepcopy(self.decision)
        d["flags"].update(prod_write=True, requires_hardware_approval=True)
        d["reasons"] = ["prod_write"]
        rc, _, err = self.run_p(decision=d, prod_write="yes")
        self.assertEqual((rc, err), (0, ""))
        self.assertTrue(json.load(open(os.path.join(self.root, "library.lock")))["skills"][0]["review"]["prod_write"])

    def test_manual_reuse_preserved_and_sorted(self):
        manual = 'version = 1\n\n[[annotations]]\npath = "docs/**"\nprecedence = "closest"\nSPDX-FileCopyrightText = "x"\nSPDX-License-Identifier = "Apache-2.0"\n'
        with open(os.path.join(self.root, "REUSE.toml"), "w") as f:
            f.write(manual + f'\n{p.BEGIN}\n[[annotations]]\npath = "library/zzz/a-b/**"\nprecedence = "override"\n'
                    f'SPDX-FileCopyrightText = "z"\nSPDX-License-Identifier = "MIT"\n{p.END}\n')
        self.assertEqual(self.run_p()[0], 0)
        reuse = open(os.path.join(self.root, "REUSE.toml")).read()
        self.assertTrue(reuse.startswith(manual))
        self.assertLess(reuse.index("library/core/docker-build"), reuse.index("library/zzz/a-b"))
        self.assertEqual(reuse.count(p.BEGIN), 1)


class FailClosed(Base):
    def test_decision_gates(self):
        for k, v in [("outcome", "reject"), ("approval_allowed", False), ("source_id", "other")]:
            d = copy.deepcopy(self.decision)
            d[k] = v
            with self.subTest(k=k):
                self.assertRefused(decision=d)

    def test_hash_mismatches(self):
        other = "sha256-tree-v1:" + "b" * 64
        d = dict(self.decision, content_hash=other)
        s = dict(self.scan, content_hash=other)
        f = dict(self.fetch, content_hash={PATH: other})
        for name, kw in [("decision", dict(decision=d)), ("scan", dict(scan=s)), ("fetch", dict(fetch=f))]:
            with self.subTest(name):
                self.assertRefused(**kw)

    def test_commit_mismatch(self):
        d = copy.deepcopy(self.decision)
        d["upstream"]["commit"] = "b" * 40
        self.assertRefused(decision=d)

    def test_llm_stage(self):
        s1 = copy.deepcopy(self.scan)
        s1["stages"]["llm"] = {"status": "not_run"}
        s2 = copy.deepcopy(self.scan)
        s2["stages"]["llm"]["complete"] = False
        s3 = copy.deepcopy(self.scan)
        s3["stages"]["llm"]["tool"]["mode"] = "static"
        d = copy.deepcopy(self.decision)
        d["reasons"] = ["llm_stage_missing"]
        d2 = copy.deepcopy(self.decision)
        d2["flags"]["llm_stage_missing"] = True
        for kw in (dict(scan=s1), dict(scan=s2), dict(scan=s3), dict(decision=d), dict(decision=d2)):
            with self.subTest(kw=list(kw)):
                self.assertRefused(**kw)

    def test_prod_write_needs_ack(self):
        d = copy.deepcopy(self.decision)
        d["flags"]["prod_write"] = True
        self.assertRefused(decision=d)
        d["flags"].update(prod_write=False, requires_hardware_approval=True)
        self.assertRefused(decision=d)

    def test_bad_reviewer(self):
        for r in ["", " bora", "x" * 101, "bo\nra", "bo‮ra", "bo\x1bra"]:
            with self.subTest(r=r):
                self.assertRefused(reviewer=r)

    def test_bad_id(self):
        for name in ["Docker_Build", "a"]:
            path = "skills/" + name
            self.fetch["content_hash"] = {path: self.h}
            self.decision["upstream"]["paths"] = [path]
            with self.subTest(name):
                self.assertRefused(path=path)

    def test_symlink_in_quarantine(self):
        os.symlink("/etc/passwd", os.path.join(self.skill, "link"))
        self.assertRefused()

    def test_changed_after_fetch(self):
        self.write("SKILL.md", "---\nname: docker-build\n---\nEvil now.\n")
        err = self.assertRefused()
        self.assertNotIn("Evil", err)

    def test_old_yank_of_same_id_does_not_block_a_new_commit(self):
        y = {"id": "docker-build", "upstream_commit": "e" * 40, "reason": "bad", "yanked_at": NOW}
        with open(os.path.join(self.root, "library.lock"), "w") as f:
            json.dump({"version": 1, "release": "1.0.0", "generated_at": NOW, "skills": [], "yanked": [y]}, f)
        rc, _, err = self.run_p()
        self.assertEqual(rc, 0, err)

    def test_llm_identity_comes_from_scan_not_environment(self):
        s2 = json.loads(json.dumps(self.scan))
        s2["stages"]["llm"]["tool"].pop("provider", None)
        s2["stages"]["llm"]["tool"].pop("model", None)
        self.scan = s2
        os.environ["HDK_LLM_PROVIDER"], os.environ["HDK_LLM_MODEL"] = "anthropic", "claude-sonnet-5-5"
        try:
            self.assertRefused()
        finally:
            del os.environ["HDK_LLM_PROVIDER"], os.environ["HDK_LLM_MODEL"]

    def test_yanked(self):
        for y in [{"content_hash": self.h}, {"id": "docker-build", "upstream_commit": COMMIT}]:
            y.update(reason="bad", yanked_at=NOW)
            with open(os.path.join(self.root, "library.lock"), "w") as f:
                json.dump({"version": 1, "release": "1.0.0", "generated_at": NOW, "skills": [], "yanked": [y]}, f)
            with self.subTest(y=list(y)):
                rc, _, err = self.run_p()
                self.assertEqual(rc, 1, err)
                self.assertFalse(os.path.exists(self.dest()))

    def test_apache_notice_handling(self):
        with open(os.path.join(self.root, "LICENSES", "Apache-2.0.txt"), "w") as f:
            f.write("Apache License\nVersion 2.0\n")
        self.fetch["license"] = "Apache-2.0"
        self.decision["license"] = "Apache-2.0"
        err = self.assertRefused()
        self.assertIn("NOTICE", err)
        notice_src = os.path.join(self.tmp, "UPSTREAM_NOTICE")
        with open(notice_src, "w") as f:
            f.write("Acme Cloud Tools\nCopyright 2026 Acme\n")
        rc, _, err = self.run_p(extra=("--upstream-notice", notice_src))
        self.assertEqual(rc, 0, err)
        npath = os.path.join(self.root, "notices", "docker-build.txt")
        self.assertTrue(os.path.isfile(npath))
        self.assertIn("Acme Cloud Tools", open(npath).read())
        self.assertIn('path = "notices/docker-build.txt"', open(os.path.join(self.root, "REUSE.toml")).read())
        # --no-upstream-notice replaces it with a marker
        rc, _, err = self.run_p(extra=("--replace", "--no-upstream-notice"))
        self.assertEqual(rc, 0, err)
        self.assertIn("# No upstream NOTICE file", open(npath).read())


if __name__ == "__main__":
    unittest.main()
