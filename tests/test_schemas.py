# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the JSON schemas (Fable review findings 8-11)."""
import copy
import json
import os
import unittest

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:  # very old jsonschema (e.g. distro packages); CI pins jsonschema 4.x
    raise unittest.SkipTest("jsonschema >= 4 with Draft 2020-12 support required")

HERE = os.path.dirname(__file__)
S = {n: json.load(open(os.path.join(HERE, "..", "schemas", f"{n}.schema.json")))
     for n in ["sources", "library-lock", "state", "widget"]}


def valid(schema, inst):
    return Draft202012Validator(S[schema], format_checker=FormatChecker()).is_valid(inst)


def src(**kw):
    s = {"id": "docker", "repo": "https://github.com/docker/skills", "commit": "a" * 40,
         "paths": ["skills/dockerfile"], "profile": "core", "license": "Apache-2.0", "status": "candidate"}
    s.update(kw)
    return {"version": 1, "sources": [s]}


def st(item=None, **kw):
    it = {"id": "run:1", "title": "api main", "status": "error"}
    it.update(item or {})
    d = {"schema_version": 1, "source": "github_actions", "generated_at": "2026-12-02T07:00:00Z",
         "status": "warn", "items": [it]}
    d.update(kw)
    return d


def wd(**kw):
    d = {"schema": 1, "id": "ci", "title": "CI", "kind": "list", "state": "ci.json"}
    d.update(kw)
    return d


SKILL = {"id": "docker-build", "profile": "core", "path": "library/core/docker-build",
         "upstream": {"repo": "https://github.com/docker/skills", "commit": "b" * 40, "path": "skills/build"},
         "license": "Apache-2.0", "content_hash": "sha256-tree-v1:" + "0" * 64,
         "scan": {"pipeline": 1, "skillspector": {"tag": "v2.13.7", "commit": "c" * 40}, "skillshare": {"tag": "v0.31.0"},
                  "llm": {"provider": "anthropic", "model": "claude-sonnet-5-5"},
                  "decision": {"outcome": "review_detailed", "policy_version": 1, "document_sha256": "d" * 64},
                  "complete": True, "scanned_at": "2026-12-02T07:00:00Z"},
         "review": {"reviewer": "bora", "reviewed_at": "2026-12-02T08:00:00Z", "prod_write": False}}


def lock(**kw):
    d = {"version": 1, "release": "0.1.0", "generated_at": "2026-12-02T09:00:00Z", "skills": [copy.deepcopy(SKILL)]}
    d.update(kw)
    return d


class Sources(unittest.TestCase):
    def test_good(self):
        self.assertTrue(valid("sources", src()))

    def test_bad_paths(self):
        for p in ["--upload-pack=x", "-rf", ".", "./", "a/./b", "a/", ".git/hooks/pre-commit", "x/.git",
                  "x\n", "..", "a/../b", "...", "/etc", "a//b", "a b"]:
            with self.subTest(p=p):
                self.assertFalse(valid("sources", src(paths=[p])))

    def test_bad_repos(self):
        for r in ["https://github.com/../..", "https://github.com/a/b\n", "http://github.com/a/b",
                  "https://github.com.evil/a/b", "https://github.com/a/b/c"]:
            with self.subTest(r=r):
                self.assertFalse(valid("sources", src(repo=r)))

    def test_trailing_newline_everywhere(self):
        self.assertFalse(valid("sources", src(id="docker\n")))
        self.assertFalse(valid("sources", src(commit="a" * 40 + "\n")))


class State(unittest.TestCase):
    def test_good(self):
        self.assertTrue(valid("state", st({"env": "prod", "link": "https://github.com/o/r/actions/runs/1",
                                           "action": {"skill": "ci-fix", "args": ["1"]}})))

    def test_dates(self):
        for d in ["yesterday", "2026-12-02", "2026-12-02T07:00:00", "2026-12-02T07:00:00Z\n"]:
            with self.subTest(d=d):
                self.assertFalse(valid("state", st(generated_at=d)))

    def test_text_injection(self):
        for t in ["\x1b]0;pwn\x07", "\x1b[2J", "a‮b", "line1\nline2", "a​b", "a\x00b", "x⁦y"]:
            with self.subTest(t=t):
                self.assertFalse(valid("state", st({"title": t})))
                self.assertFalse(valid("state", st(message=t)))

    def test_numbers_bounded(self):
        self.assertFalse(valid("state", st({"value": 10 ** 400})))
        self.assertFalse(valid("state", st({"value": 1e308})))
        self.assertFalse(valid("state", st(summary={"ok": 10 ** 100})))
        self.assertTrue(valid("state", st({"value": 42.5})))

    def test_links(self):
        for link in ["https://github.com@evil.example/x", "https://xn--gthub-cta.com/", "https://gіthub.com/",
                     "https://a/\x1b[31m", "https://a/‮", "https://a\n", "https://a/\"onclick=", "https://a/\x00",
                     "http://github.com/", "javascript:alert(1)"]:
            with self.subTest(link=link):
                self.assertFalse(valid("state", st({"link": link})))

    def test_action_args(self):
        for a in ["--force", "-rf", "../../etc/passwd", "/etc/shadow", "https://evil.example/x", "@/etc/passwd",
                  "a\n", "a b", "a;b"]:
            with self.subTest(a=a):
                self.assertFalse(valid("state", st({"action": {"skill": "ci-fix", "args": [a]}})))

    def test_no_extra_fields(self):
        self.assertFalse(valid("state", st(token="abc")))
        self.assertFalse(valid("state", st({"prod_write": False})))


class Widget(unittest.TestCase):
    def test_good(self):
        self.assertTrue(valid("widget", wd()))
        self.assertTrue(valid("widget", wd(on_click="item_action", allowed_skills=["ci-fix"])))

    def test_item_action_needs_allowlist(self):
        self.assertFalse(valid("widget", wd(on_click="item_action")))
        self.assertFalse(valid("widget", wd(on_click="item_action", allowed_skills=[])))

    def test_bad(self):
        for kw in [dict(state="../x.json"), dict(state="gh.json\n"), dict(state="a/b.json"), dict(command="sh"),
                   dict(title="\x1b[2J"), dict(kind="image"), dict(url="https://x")]:
            with self.subTest(kw=kw):
                self.assertFalse(valid("widget", wd(**kw)))


class Lock(unittest.TestCase):
    def test_good(self):
        self.assertTrue(valid("library-lock", lock()))

    def test_scan_gates(self):
        for path, val in [(("decision", "outcome"), "reject"), (("decision", "outcome"), "review_medium"),
                          (("decision", "document_sha256"), "d" * 63), (("decision", "document_sha256"), "d" * 64 + "\n"),
                          (("llm",), None), (("llm", "provider"), "openai"), (("llm", "model"), "m" * 101),
                          (("skillspector", "commit"), "c" * 39), (("skillshare",), {}), (("pipeline",), 0),
                          (("complete",), False), (("scanned_at",), "nope"), (("static_score",), 5)]:
            s = copy.deepcopy(SKILL)
            node = s["scan"]
            for k in path[:-1]:
                node = node[k]
            node[path[-1]] = val
            with self.subTest(field=path, val=val):
                self.assertFalse(valid("library-lock", lock(skills=[s])))

    def test_scan_required_fields(self):
        for k in ["pipeline", "skillspector", "skillshare", "llm", "decision", "complete", "scanned_at"]:
            s = copy.deepcopy(SKILL)
            del s["scan"][k]
            with self.subTest(missing=k):
                self.assertFalse(valid("library-lock", lock(skills=[s])))
        s = copy.deepcopy(SKILL)
        s["scan"]["decision"]["outcome"] = "review_light"
        self.assertTrue(valid("library-lock", lock(skills=[s])))

    def test_release_format(self):
        for r in ["01.0.0", "1.0", "1.0.0-rc1", "1.0.0\n"]:
            with self.subTest(r=r):
                self.assertFalse(valid("library-lock", lock(release=r)))

    def test_upstream_path_traversal(self):
        s = copy.deepcopy(SKILL)
        s["upstream"]["path"] = "../../x"
        self.assertFalse(valid("library-lock", lock(skills=[s])))

    def test_hash_trailing_newline(self):
        s = copy.deepcopy(SKILL)
        s["content_hash"] += "\n"
        self.assertFalse(valid("library-lock", lock(skills=[s])))

    def test_yank_by_id_and_commit(self):
        self.assertTrue(valid("library-lock", lock(yanked=[{"id": "docker-build", "upstream_commit": "b" * 40,
                                                             "reason": "malicious", "yanked_at": "2026-12-02T10:00:00Z"}])))
        self.assertFalse(valid("library-lock", lock(yanked=[{"reason": "x", "yanked_at": "2026-12-02T10:00:00Z"}])))


if __name__ == "__main__":
    unittest.main()
