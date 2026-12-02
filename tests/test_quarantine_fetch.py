# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/quarantine_fetch.py against hostile local upstream repos and a hostile
local environment."""
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import quarantine_fetch as qf  # noqa: E402

MIT = "MIT License\n\nCopyright (c) 2026 Example\n\n" + qf.lt.MIT_BODY + "\n"
ENV = {"PATH": os.environ["PATH"], "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def g(cwd, *args, data=None):
    return subprocess.run(["git", "-c", "init.defaultBranch=main", *args], cwd=cwd, env=ENV, input=data,
                          check=True, capture_output=True).stdout.decode().strip()


class Upstream:
    def __init__(self):
        self.dir = tempfile.mkdtemp(prefix="hdk-up-")
        g(self.dir, "init", "-q")
        g(self.dir, "config", "uploadpack.allowAnySHA1InWant", "true")
        g(self.dir, "config", "uploadpack.allowFilter", "true")
        self.write("LICENSE", MIT)
        self.write("skills/ok/SKILL.md", "---\nname: ok\ndescription: d\n---\nbody\n")
        self.write("skills/ok/scripts/run.sh", "#!/bin/sh\necho hi\n", 0o755)

    def write(self, rel, text, mode=0o644):
        p = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb" if isinstance(text, bytes) else "w") as f:
            f.write(text)
        os.chmod(p, mode)

    def commit(self):
        g(self.dir, "add", "-A")
        g(self.dir, "commit", "-q", "-m", "c")
        return g(self.dir, "rev-parse", "HEAD")


class Base(unittest.TestCase):
    def setUp(self):
        self.up = Upstream()
        self.out = tempfile.mkdtemp(prefix="hdk-q-")

    def tearDown(self):
        shutil.rmtree(self.up.dir, ignore_errors=True)
        shutil.rmtree(self.out, ignore_errors=True)

    def src(self, commit, **kw):
        s = {"id": "demo", "repo": self.up.dir, "commit": commit, "paths": ["skills/ok"],
             "license": "MIT", "status": "candidate"}
        s.update(kw)
        return s

    def run_fetch(self, commit, **kw):
        return qf.fetch(self.src(commit, **kw), self.out, _allow_file_remote=True)

    def leftovers(self):
        found = []
        for dp, dns, fns in os.walk(self.out):
            found += [os.path.join(dp, n) for n in dns + fns]
        return found

    def assertFails(self, commit, msg, **kw):
        with self.assertRaises(qf.FetchError) as cm:
            self.run_fetch(commit, **kw)
        self.assertIn(msg, str(cm.exception))
        # nothing written, not even a hidden .partial-* folder
        self.assertEqual([p for p in self.leftovers() if not os.path.isdir(p) or os.listdir(p)], [])


class TestHappyPath(Base):
    def test_fetch_modes_and_scope(self):
        c = self.up.commit()
        r = self.run_fetch(c)
        dest = os.path.join(self.out, "demo", c)
        self.assertEqual(r["dest"], dest)
        self.assertEqual(r["content_hash"]["skills/ok"], qf.ch.tree_hash(os.path.join(self.up.dir, "skills", "ok")))
        mode = lambda *p: stat.S_IMODE(os.stat(os.path.join(dest, *p)).st_mode)  # noqa: E731
        self.assertEqual(mode("skills", "ok", "scripts", "run.sh"), 0o700)
        self.assertEqual(mode("skills", "ok", "SKILL.md"), 0o600)
        for d in (("skills",), ("skills", "ok"), ("skills", "ok", "scripts")):
            self.assertEqual(mode(*d), 0o700, d)
        self.assertFalse(os.path.exists(os.path.join(dest, "LICENSE")))
        with self.assertRaises(qf.FetchError):
            self.run_fetch(c)  # never overwrites

    def test_lowercase_and_executable_license_ok(self):
        os.rename(os.path.join(self.up.dir, "LICENSE"), os.path.join(self.up.dir, "license.md"))
        os.chmod(os.path.join(self.up.dir, "license.md"), 0o755)
        self.run_fetch(self.up.commit())


class TestProvenanceAndPinning(Base):
    def test_commit_only_on_pull_ref_refused(self):
        base = self.up.commit()
        self.up.write("skills/ok/evil.md", "x")
        g(self.up.dir, "add", "-A")
        tree = g(self.up.dir, "write-tree")
        pr = g(self.up.dir, "commit-tree", tree, "-p", base, "-m", "pr", data=b"")
        g(self.up.dir, "update-ref", "refs/pull/1/head", pr)
        g(self.up.dir, "reset", "-q", "--hard", base)
        self.assertFails(pr, "not on any upstream branch or tag")

    def test_commit_on_tag_ok(self):
        c = self.up.commit()
        self.up.write("skills/ok/new.md", "y")
        self.up.commit()
        g(self.up.dir, "tag", "v1", c)
        self.run_fetch(c)  # older commit, reachable from main and the tag

    def test_unknown_or_short_sha(self):
        self.up.commit()
        self.assertFails("0" * 40, "not on any upstream branch")
        with self.assertRaises(qf.FetchError):
            self.run_fetch("abc123")


class TestInputValidation(Base):
    def test_repo_urls(self):
        c = self.up.commit()
        for repo in (self.up.dir, "file:///tmp/x", "https://gitlab.com/a/b", "https://github.com/a/..",
                     "https://github.com/a/.hidden", "ssh://git@github.com/a/b", "https://github.com.evil.invalid/a/b",
                     "https://github.com/a/b\n"):
            with self.assertRaises(qf.FetchError, msg=repo):
                qf.fetch(dict(self.src(c), repo=repo), self.out)

    def test_id_and_paths(self):
        c = self.up.commit()
        for kw in ({"id": "../../escaped"}, {"paths": ["../etc"]}, {"paths": []}, {"paths": [".git/hooks"]},
                   {"paths": ["skills/ok", "Skills/ok"]}, {"paths": ["skills", "skills/ok"]},
                   {"license": "G" + "PL-3.0-only"}):
            with self.assertRaises(qf.FetchError, msg=str(kw)):
                self.run_fetch(c, **kw)
        self.assertEqual(self.leftovers(), [])


class TestHostileTree(Base):
    def test_symlink(self):
        os.symlink("/etc/passwd", os.path.join(self.up.dir, "skills", "ok", "leak"))
        self.assertFails(self.up.commit(), "symlink")

    def test_submodule(self):
        c0 = self.up.commit()
        g(self.up.dir, "update-index", "--add", "--cacheinfo", f"160000,{c0},skills/ok/sub")
        g(self.up.dir, "commit", "-q", "-m", "sub")
        self.assertFails(g(self.up.dir, "rev-parse", "HEAD"), "submodule")

    def test_lfs_pointer(self):
        self.up.write("skills/ok/big.bin", "version https://git-lfs.github.com/spec/v1\noid sha256:00\nsize 1\n")
        self.assertFails(self.up.commit(), "LFS")

    def test_bad_name_and_case_collision(self):
        self.up.write("skills/ok/con", "x")
        self.assertFails(self.up.commit(), "non-portable")
        os.remove(os.path.join(self.up.dir, "skills", "ok", "con"))
        self.up.write("skills/ok/Readme.md", "a")
        self.up.write("skills/ok/README.md", "b")
        self.assertFails(self.up.commit(), "collision")

    def test_non_utf8_name(self):
        c0 = self.up.commit()
        blob = g(self.up.dir, "hash-object", "-w", "--stdin", data=b"x")
        g(self.up.dir, "update-index", "--add", "--cacheinfo", f"100644,{blob},skills/ok/\udcff".encode(
            "utf-8", "surrogateescape").decode("utf-8", "surrogateescape"))
        g(self.up.dir, "commit", "-q", "-m", "bad")
        self.assertNotEqual(c0, g(self.up.dir, "rev-parse", "HEAD"))
        self.assertFails(g(self.up.dir, "rev-parse", "HEAD"), "non-UTF-8")

    def test_missing_path(self):
        self.assertFails(self.up.commit(), "empty or missing", paths=["skills/nope"])

    def test_size_checked_before_reading(self):
        # A file over the limit is refused from ls-tree sizes; cat-file is never called for it.
        self.up.write("skills/ok/big.txt", "x" * 64)
        c = self.up.commit()
        with mock.patch.object(qf.ch, "MAX_FILE_BYTES", 32), \
                mock.patch.object(qf, "_read_blobs", wraps=qf._read_blobs) as rb:
            self.assertFails(c, "too large")
            for call in rb.call_args_list:
                self.assertNotIn(64, call.args[2].values())  # the oversized file is never read

    def test_tree_bomb_capped(self):
        # 10 levels of 4 identical subtrees: tiny repo, 4**10 files if listed fully.
        blob = g(self.up.dir, "hash-object", "-w", "--stdin", data=b"x")
        tree = g(self.up.dir, "mktree", data=f"100644 blob {blob}\tf\n".encode())
        for _ in range(10):
            tree = g(self.up.dir, "mktree", data="".join(f"040000 tree {tree}\t{n}\n" for n in "abcd").encode())
        base = self.up.commit()
        # Splice the bomb into skills/ok without ever expanding it in an index.
        ok = g(self.up.dir, "rev-parse", f"{base}:skills/ok")
        ok_entries = g(self.up.dir, "ls-tree", ok) + f"\n040000 tree {tree}\tbomb\n"
        ok2 = g(self.up.dir, "mktree", data=ok_entries.encode())
        skills = g(self.up.dir, "ls-tree", f"{base}:skills").replace(ok, ok2)
        skills2 = g(self.up.dir, "mktree", data=(skills + "\n").encode())
        root = g(self.up.dir, "ls-tree", base).replace(g(self.up.dir, "rev-parse", f"{base}:skills"), skills2)
        root2 = g(self.up.dir, "mktree", data=(root + "\n").encode())
        c = g(self.up.dir, "commit-tree", root2, "-p", base, "-m", "bomb", data=b"")
        g(self.up.dir, "update-ref", "refs/heads/main", c)
        with mock.patch.object(qf, "LS_TREE_CAP", 2 * 1024 * 1024):
            with self.assertRaises(qf.FetchError) as cm:
                self.run_fetch(c)
        self.assertRegex(str(cm.exception), "too many files|output too large")


class TestLicense(Base):
    def test_declared_mismatch(self):
        self.assertFails(self.up.commit(), "does not match Apache-2.0", license="Apache-2.0")

    def test_rider_second_license_nested_license_notice(self):
        cases = [
            ("LICENSE", MIT + "\nThis software may not be used for commercial purposes.\n"),
            ("LICENSE-COMMERCIAL", "Business Source " + "License 1.1\n"),
            ("skills/ok/LICENSE.txt", "Proprietary. All rights reserved by Example Corp; no redistribution.\n"),
            ("skills/LICENSE", "Some other terms.\n"),
        ]
        for rel, text in cases:
            with self.subTest(rel=rel):
                self.up.write(rel, text)
                self.assertFails(self.up.commit(), "does not match MIT")
                if rel == "LICENSE":
                    self.up.write("LICENSE", MIT)
                else:
                    os.remove(os.path.join(self.up.dir, rel))
        self.up.write("NOTICE", "Free for non" + "-commercial use only.\n")
        self.assertFails(self.up.commit(), "NOTICE: notice file")

    def test_round_two_bypasses(self):
        cases = [  # (file, content) each must be refused on its own
            ("LICENSE", "Copyright (c) 2026 Evil Corp. Use in production requires a paid subscription\n\n"
             + qf.lt.MIT_BODY),
            ("LICENSE", MIT + "\nFee required for business use; contact sales for a key.\n"),
            ("skills/ok/sub/LICENSE", "Proprietary.\n"),
            ("skills/ok/LICENSE.txt", "Source-available, see terms.\n"),
            ("COMMERCIAL-LICENSE.md", "Paid license.\n"),
            ("LICENSE2", "Other terms.\n"),
            ("UNLICENSE", "This is free and unencumbered software.\n"),
            ("EULA.md", "End user agreement.\n"),
            ("LICENSES/BUSL.txt", "Other terms.\n"),
            ("THIRD_PARTY_NOTICES.md", "Bundled under a non" + "-commercial license.\n"),
        ]
        for rel, text in cases:
            with self.subTest(rel=rel, text=text[:30]):
                self.up.write(rel, text)
                with self.assertRaises(qf.FetchError):
                    self.run_fetch(self.up.commit())
                if rel == "LICENSE":
                    self.up.write("LICENSE", MIT)
                else:
                    os.remove(os.path.join(self.up.dir, rel))
        self.assertEqual(self.leftovers(), [])

    def test_report_lists_copyright_lines(self):
        r = self.run_fetch(self.up.commit())
        self.assertEqual(r["license_review"], [{"file": "LICENSE", "copyright": ["Copyright (c) 2026 Example"]}])
        self.assertIn("human", r["note"])

    def test_missing_root_license(self):
        os.remove(os.path.join(self.up.dir, "LICENSE"))
        self.assertFails(self.up.commit(), "no LICENSE")

    def test_per_path_license_without_root(self):
        os.remove(os.path.join(self.up.dir, "LICENSE"))
        self.up.write("skills/ok/LICENSE.txt", MIT)
        self.run_fetch(self.up.commit())
        shutil.rmtree(os.path.join(self.out, "demo"))
        self.up.write("skills/two/SKILL.md", "---\nname: two\ndescription: d\n---\n")
        self.assertFails(self.up.commit(), "no LICENSE", paths=["skills/ok", "skills/two"])

    def test_license_directory_or_symlink(self):
        os.remove(os.path.join(self.up.dir, "LICENSE"))
        self.up.write("LICENSE/MIT.txt", MIT)
        self.assertFails(self.up.commit(), "no LICENSE")  # a folder is not a root license
        shutil.rmtree(os.path.join(self.up.dir, "LICENSE"))
        self.up.write("real.txt", MIT)
        os.symlink("real.txt", os.path.join(self.up.dir, "LICENSE"))
        self.assertFails(self.up.commit(), "not a plain file")


class TestHostileEnvironment(Base):
    """Upstream config and hooks never travel to the client, so the real risk is a hostile
    environment around the fetch. None of these may run code or change the result."""

    def test_parent_git_environment_ignored(self):
        c = self.up.commit()
        marker = os.path.join(self.out, "pwned")
        evil = tempfile.mkdtemp(prefix="hdk-evil-")
        try:
            hooks = os.path.join(evil, "hooks")
            os.makedirs(hooks)
            for name in ("reference-transaction", "post-checkout", "pre-auto-gc", "post-index-change"):
                p = os.path.join(hooks, name)
                with open(p, "w") as f:
                    f.write(f"#!/bin/sh\ntouch {marker}\n")
                os.chmod(p, 0o755)
            os.makedirs(os.path.join(evil, "xdg", "git"))
            with open(os.path.join(evil, "xdg", "git", "config"), "w") as f:
                f.write(f"[core]\n\thooksPath = {hooks}\n\tfsmonitor = {hooks}/post-checkout\n")
            with open(os.path.join(evil, ".gitconfig"), "w") as f:
                f.write(f"[core]\n\thooksPath = {hooks}\n[url \"/nonexistent/\"]\n\tinsteadOf = {self.up.dir}\n")
            os.makedirs(os.path.join(evil, "tmpl"))
            shutil.copytree(hooks, os.path.join(evil, "tmpl", "hooks"))
            hostile = {"HOME": evil, "XDG_CONFIG_HOME": os.path.join(evil, "xdg"),
                       "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": hooks,
                       "GIT_TEMPLATE_DIR": os.path.join(evil, "tmpl"), "GIT_DIR": evil,
                       "GIT_SSH_COMMAND": f"touch {marker}"}
            with mock.patch.dict(os.environ, hostile):
                r = self.run_fetch(c)
            self.assertFalse(os.path.exists(marker))
            self.assertTrue(r["content_hash"]["skills/ok"].startswith("sha256-tree-v1:"))
        finally:
            shutil.rmtree(evil, ignore_errors=True)

    def test_attributes_not_applied(self):
        self.up.write(".gitattributes", "* filter=evil export-subst\n")
        self.up.write("skills/ok/x.txt", "$Format:%H$\n")
        r = self.run_fetch(self.up.commit())
        with open(os.path.join(r["dest"], "skills", "ok", "x.txt")) as f:
            self.assertEqual(f.read(), "$Format:%H$\n")


if __name__ == "__main__":
    unittest.main()
