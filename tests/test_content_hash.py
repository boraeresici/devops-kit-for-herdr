# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
import hashlib
import os
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts", "lib"))
import content_hash as ch  # noqa: E402


def make(root, files):
    for rel, data in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "skill")
        os.mkdir(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def other(self):
        p = os.path.join(self.tmp.name, "other")
        os.mkdir(p)
        return p

    def assertRejected(self, root=None):
        with self.assertRaises(ch.ContentHashError):
            ch.tree_hash(root or self.root)


class Canonical(Base):
    def test_deterministic_and_prefixed(self):
        make(self.root, {"SKILL.md": b"# hi\n", "scripts/a.sh": b"echo a\n"})
        h = ch.tree_hash(self.root)
        self.assertEqual(h, ch.tree_hash(self.root))
        self.assertTrue(h.startswith("sha256-tree-v1:"))

    def test_known_vector(self):
        make(self.root, {"SKILL.md": b"hello\n"})
        fh = hashlib.sha256(b"hello\n").hexdigest()
        expected = hashlib.sha256(b"hdk-tree-v1\nF\0-\0SKILL.md\0" + fh.encode() + b"\n").hexdigest()
        self.assertEqual(ch.tree_hash(self.root), "sha256-tree-v1:" + expected)

    def test_content_change(self):
        make(self.root, {"SKILL.md": b"a"})
        h = ch.tree_hash(self.root)
        make(self.root, {"SKILL.md": b"b"})
        self.assertNotEqual(h, ch.tree_hash(self.root))

    def test_rename(self):
        make(self.root, {"a.md": b"x"})
        h = ch.tree_hash(self.root)
        os.rename(os.path.join(self.root, "a.md"), os.path.join(self.root, "b.md"))
        self.assertNotEqual(h, ch.tree_hash(self.root))

    def test_exec_bit(self):
        make(self.root, {"run.sh": b"echo\n"})
        h = ch.tree_hash(self.root)
        p = os.path.join(self.root, "run.sh")
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        self.assertNotEqual(h, ch.tree_hash(self.root))

    def test_other_mode_bits_ignored(self):
        make(self.root, {"a.md": b"x"})
        p = os.path.join(self.root, "a.md")
        os.chmod(p, 0o644)
        h = ch.tree_hash(self.root)
        os.chmod(p, 0o600)
        self.assertEqual(h, ch.tree_hash(self.root))

    def test_empty_dir_ignored(self):
        make(self.root, {"a.md": b"x"})
        h = ch.tree_hash(self.root)
        os.mkdir(os.path.join(self.root, "empty"))
        self.assertEqual(h, ch.tree_hash(self.root))

    def test_order_independent(self):
        make(self.root, {"b.md": b"1", "a.md": b"2", "dir/c.md": b"3"})
        o = self.other()
        make(o, {"dir/c.md": b"3", "a.md": b"2", "b.md": b"1"})
        self.assertEqual(ch.tree_hash(self.root), ch.tree_hash(o))

    def test_path_boundary(self):
        make(self.root, {"a/bc": b"x"})
        o = self.other()
        make(o, {"ab/c": b"x"})
        self.assertNotEqual(ch.tree_hash(self.root), ch.tree_hash(o))

    def test_hidden_files_included(self):
        make(self.root, {"a.md": b"x"})
        h = ch.tree_hash(self.root)
        make(self.root, {".env": b"SECRET=1"})
        self.assertNotEqual(h, ch.tree_hash(self.root))


class Rejections(Base):
    def test_empty_tree(self):
        self.assertRejected()

    def test_only_empty_dirs(self):
        for i in range(50):
            os.mkdir(os.path.join(self.root, f"d{i}"))
        self.assertRejected()

    def test_symlink(self):
        make(self.root, {"a.md": b"x"})
        os.symlink("/etc/passwd", os.path.join(self.root, "link"))
        self.assertRejected()

    def test_dir_symlink(self):
        make(self.root, {"a.md": b"x"})
        os.symlink(self.tmp.name, os.path.join(self.root, "dirlink"))
        self.assertRejected()

    def test_root_symlink(self):
        make(self.root, {"a.md": b"x"})
        link = os.path.join(self.tmp.name, "rootlink")
        os.symlink(self.root, link)
        self.assertRejected(link)

    def test_fifo(self):
        make(self.root, {"a.md": b"x"})
        os.mkfifo(os.path.join(self.root, "pipe"))
        self.assertRejected()

    def test_git_variants(self):
        for name in [".git", ".GIT", ".Git"]:
            r = os.path.join(self.tmp.name, "g" + str(abs(hash(name))))
            make(r, {"a.md": b"x", f"{name}/config": b"x"})
            self.assertRejected(r)

    def test_bad_names(self):
        bad = ["a\\b", "a\nb", "\x1b[31mred", "‮gnp.sh", "café.md", "café.md",
               "x.", "CON", "con.txt", "lpt1", "a b", "-rf", "a:b", "x‌"]
        for i, name in enumerate(bad):
            r = os.path.join(self.tmp.name, f"n{i}")
            os.mkdir(r)
            make(r, {"ok.md": b"x"})
            try:
                with open(os.path.join(r, name), "wb") as f:
                    f.write(b"x")
            except OSError:
                continue  # filesystem refused the name; nothing to test
            with self.subTest(name=name):
                self.assertRejected(r)

    def test_case_collision_file(self):
        make(self.root, {"Skill.md": b"x", "skill.md": b"y"})
        if len(os.listdir(self.root)) < 2:
            self.skipTest("case-insensitive filesystem")
        self.assertRejected()

    def test_case_collision_dir(self):
        make(self.root, {"Docs/a.md": b"x", "docs/b.md": b"y"})
        if len(os.listdir(self.root)) < 2:
            self.skipTest("case-insensitive filesystem")
        self.assertRejected()

    def test_deep_tree(self):
        p = self.root
        for _ in range(ch.MAX_DEPTH + 5):
            p = os.path.join(p, "d")
            os.mkdir(p)
        make(p, {"f": b"x"})
        self.assertRejected()

    def test_very_deep_tree_no_recursion_error(self):
        p = self.root
        # Deep enough to exceed MAX_DEPTH by far; the walk is iterative, so this must be a
        # ContentHashError, never a RecursionError. (Not deeper: Python 3.10's rmtree in the
        # test cleanup is itself recursive.)
        for _ in range(300):
            p = os.path.join(p, "d")
            os.mkdir(p)
        make(p, {"f": b"x"})
        self.assertRejected()

    def test_dir_limit(self):
        old = ch.MAX_DIRS
        ch.MAX_DIRS = 5
        try:
            make(self.root, {"a.md": b"x"})
            for i in range(6):
                os.mkdir(os.path.join(self.root, f"d{i}"))
            self.assertRejected()
        finally:
            ch.MAX_DIRS = old

    def test_file_size_limit(self):
        old = ch.MAX_FILE_BYTES
        ch.MAX_FILE_BYTES = 10
        try:
            make(self.root, {"big": b"x" * 11})
            self.assertRejected()
        finally:
            ch.MAX_FILE_BYTES = old

    def test_total_size_limit(self):
        old = ch.MAX_TOTAL_BYTES
        ch.MAX_TOTAL_BYTES = 10
        try:
            make(self.root, {"a": b"x" * 6, "b": b"y" * 6})
            self.assertRejected()
        finally:
            ch.MAX_TOTAL_BYTES = old

    def test_file_count_limit(self):
        old = ch.MAX_FILES
        ch.MAX_FILES = 2
        try:
            make(self.root, {"a": b"1", "b": b"2", "c": b"3"})
            self.assertRejected()
        finally:
            ch.MAX_FILES = old


class Races(Base):
    """Swap an entry for a symlink between stat and open (Fable finding #1)."""

    def _race(self, target_rel, outside_is_dir):
        outside = os.path.join(self.tmp.name, "outside")
        if outside_is_dir:
            os.mkdir(outside)
            make(outside, {"a": b"OUTSIDE-SECRET"})
        else:
            make(self.tmp.name, {"outside": b"OUTSIDE-SECRET"})
        real_stat = os.stat
        state = {"done": False}

        def racing_stat(path, *a, **k):
            st = real_stat(path, *a, **k)
            if path == os.path.basename(target_rel) and k.get("dir_fd") is not None and not state["done"]:
                state["done"] = True
                full = os.path.join(self.root, target_rel)
                os.rename(full, full + ".bak")
                os.symlink(outside, full)
            return st

        ch.os.stat = racing_stat
        try:
            self.assertRejected()
        finally:
            ch.os.stat = real_stat
        self.assertTrue(state["done"], "race was not triggered")

    def test_dir_swapped_for_symlink(self):
        make(self.root, {"sub/a": b"benign"})
        self._race("sub", True)

    def test_file_swapped_for_symlink(self):
        make(self.root, {"a.md": b"benign"})
        self._race("a.md", False)

    def test_file_swapped_for_fifo_does_not_block(self):
        make(self.root, {"a.md": b"benign"})
        real_stat = os.stat
        state = {"done": False}

        def racing_stat(path, *a, **k):
            st = real_stat(path, *a, **k)
            if path == "a.md" and not state["done"]:
                state["done"] = True
                full = os.path.join(self.root, "a.md")
                os.rename(full, full + ".bak")
                os.mkfifo(full)
            return st

        ch.os.stat = racing_stat
        try:
            self.assertRejected()  # must not hang on open()
        finally:
            ch.os.stat = real_stat


class Cli(Base):
    def test_cli_error_exit(self):
        import subprocess
        script = os.path.join(os.path.dirname(__file__), "..", "scripts", "lib", "content_hash.py")
        out = subprocess.run([sys.executable, script, self.root], capture_output=True, text=True)
        self.assertEqual(out.returncode, 1)
        self.assertIn("no files", out.stderr)


if __name__ == "__main__":
    unittest.main()
