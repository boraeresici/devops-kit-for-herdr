# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Phase 2 / S4: secrets, setup, PreToolUse guardrail hook, and action log."""
import datetime as dt
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(REPO, "scripts"))
sys.path.insert(0, os.path.join(REPO, "scripts", "lib"))

import action_log as al  # noqa: E402
import hdk_pretool_hook as hook  # noqa: E402
import secrets as sec  # noqa: E402
import setup as stp  # noqa: E402


class TestSecrets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hdk-sec-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state = os.path.join(self.tmp, "state")
        self.backend = sec.MemoryBackend()
        self.now = dt.datetime(2026, 12, 11, 12, 0, 0, tzinfo=dt.timezone.utc)

    def test_set_get_list_delete_and_host_binding(self):
        sec.set_secret(self.backend, self.state, "github", "api.github.com", "token",
                       "ghp_example_secret_value_12345", now=self.now)
        self.assertEqual(
            sec.get_secret(self.backend, self.state, "github", "api.github.com", "token", now=self.now),
            "ghp_example_secret_value_12345",
        )
        # Host mismatch must be refused (THREAT_MODEL TB1 #16).
        with self.assertRaises(sec.SecretError):
            sec.get_secret(self.backend, self.state, "github", "evil.example", "token", now=self.now)
        # Metadata file has 0600 permissions and never contains the secret value.
        meta_path = os.path.join(self.state, sec.META_FILE)
        self.assertEqual(os.stat(meta_path).st_mode & 0o777, 0o600)
        with open(meta_path, encoding="utf-8") as f:
            self.assertNotIn("ghp_example_secret_value_12345", f.read())
        items = sec.list_secrets(self.state, now=self.now)
        self.assertEqual(len(items), 1)
        self.assertFalse(items[0]["expired"])
        sec.delete_secret(self.backend, self.state, "github", "api.github.com", "token")
        self.assertEqual(sec.list_secrets(self.state, now=self.now), [])

    def test_rw_scope_and_expiry_gt_90_refused(self):
        with self.assertRaises(sec.SecretError):
            sec.set_secret(self.backend, self.state, "github", "api.github.com", "token", "val123456",
                           scope="rw", now=self.now)
        with self.assertRaises(sec.SecretError):
            sec.set_secret(self.backend, self.state, "github", "api.github.com", "token", "val123456",
                           expires_days=91, now=self.now)
        sec.set_secret(self.backend, self.state, "github", "api.github.com", "token", "val123456",
                       expires_days=30, now=self.now)
        after = self.now + dt.timedelta(days=31)
        with self.assertRaises(sec.SecretError) as cm:
            sec.get_secret(self.backend, self.state, "github", "api.github.com", "token", now=after)
        self.assertIn("expired", str(cm.exception))

    def test_exec_injects_env_and_redact_masks(self):
        secret_val = "test_secret_token_987654"
        sec.set_secret(self.backend, self.state, "sentry", "sentry.io", "auth", secret_val, now=self.now)
        rc = sec.exec_with_secrets(
            self.backend, self.state, "sentry", "sentry.io",
            ["SENTRY_AUTH=auth"],
            [sys.executable, "-c", f"import os, sys; sys.exit(0 if os.environ.get('SENTRY_AUTH') == {secret_val!r} else 1)"],
            now=self.now,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(sec.redact(f"header {secret_val} end", [secret_val]), "header [REDACTED] end")


class TestSetup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hdk-setup-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cfg = os.path.join(self.tmp, "config")
        self.state = os.path.join(self.tmp, "state")

    def test_setup_creates_private_dirs_and_approves_inventory(self):
        r = stp.setup(self.cfg, self.state, REPO, backend="keychain", profiles=["core"])
        self.assertTrue(r["created_inventory"])
        self.assertEqual(os.stat(self.cfg).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.cfg, "state")).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(r["inventory_path"]).st_mode & 0o777, 0o600)
        self.assertTrue(os.path.isfile(os.path.join(self.state, "approved-hosts.json")))
        # Second run keeps existing inventory.
        r2 = stp.setup(self.cfg, self.state, REPO, backend="keychain", profiles=["core"])
        self.assertFalse(r2["created_inventory"])

    def test_setup_refuses_plaintext_secret_in_inventory(self):
        stp.setup(self.cfg, self.state, REPO)
        inv = os.path.join(self.cfg, "inventory.yaml")
        with open(inv, "a", encoding="utf-8") as f:
            f.write("\ntoken: ghp_" + "A" * 36 + "\n")
        with self.assertRaises(stp.SetupError) as cm:
            stp.setup(self.cfg, self.state, REPO)
        self.assertIn("plaintext secret", str(cm.exception))


class TestPretoolHookAndActionLog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hdk-hook-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.state = os.path.join(self.tmp, "state")

    def _run_hook(self, payload):
        buf = io.StringIO(json.dumps(payload))
        out = io.StringIO()
        real_stdout = sys.stdout
        try:
            sys.stdout = out
            rc = hook.main(stdin=buf, state_dir=self.state)
        finally:
            sys.stdout = real_stdout
        return rc, out.getvalue()

    def test_blocks_destructive_secret_and_write_ssh_commands(self):
        blocked = [
            {"tool_name": "Bash", "tool_input": {"command": "rm -rf /var/lib/app"}},
            {"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}},
            {"tool_name": "Bash", "tool_input": {"command": "security find-generic-password -s hdk -w"}},
            {"tool_name": "Bash", "tool_input": {"command": "ssh ops-agent@app-vps-prod uptime"}},
            {"tool_name": "Bash", "tool_input": {"command": "cat /proc/1234/environ"}},
            {"tool_name": "Read", "tool_input": {"file_path": "~/.ssh/id_ed25519"}},
            {"tool_name": "Read", "tool_input": {"file_path": "/tmp/app/.env"}},
            {"tool_name": "Write", "tool_input": {"file_path": "~/.config/hdk/state/ci.json"}},
            {"tool_name": "Edit", "tool_input": {"file_path": "~/.claude/settings.json"}},
        ]
        for p in blocked:
            with self.subTest(p=p):
                rc, out = self._run_hook(p)
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(out)["decision"], "block")

    def test_allows_safe_commands_and_scrubs_action_log(self):
        rc, out = self._run_hook({"tool_name": "Bash", "tool_input": {"command": "git status --short"}})
        self.assertEqual((rc, out), (0, ""))
        # Verify action log exists with mode 0600 and scrubs secrets.
        al.append_event(self.state, tool="Bash", decision="allow", summary="curl -H 'Bearer ghp_" + "Z" * 30 + "'")
        log_path = os.path.join(self.state, al.LOG_NAME)
        self.assertEqual(os.stat(log_path).st_mode & 0o777, 0o600)
        with open(log_path, encoding="utf-8") as f:
            content = f.read()
        self.assertNotIn("Z" * 30, content)
        self.assertIn("[REDACTED]", content)

    def test_malformed_json_fails_closed(self):
        out = io.StringIO()
        real_stdout = sys.stdout
        try:
            sys.stdout = out
            rc = hook.main(stdin=io.StringIO("{not json"), state_dir=self.state)
        finally:
            sys.stdout = real_stdout
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(out.getvalue())["decision"], "block")


class TestReviewRegressions(unittest.TestCase):
    def test_power_words_block_only_in_command_position(self):
        def ev(cmd):
            return hook.evaluate({"tool_name": "Bash", "tool_input": {"command": cmd}})[0]
        for cmd in ("git log --grep reboot", "grep -r shutdown docs/", "cat notes/halt.md"):
            self.assertTrue(ev(cmd), cmd)
        for cmd in ("reboot", "sudo reboot", "sudo -n shutdown -h now", "ls && poweroff", "systemctl reboot", "true; halt"):
            self.assertFalse(ev(cmd), cmd)

    def test_admin_identity_is_blocked_for_agents(self):
        def ev(cmd):
            return hook.evaluate({"tool_name": "Bash", "tool_input": {"command": cmd}})[0]
        for cmd in ("ssh ops-admin@app-vps-prod", "scp f ops-admin@h:/tmp/", "rsync -a x ops-admin@h:/x",
                    "ansible-playbook -u ops-admin site.yml", "ansible-playbook site.yml -e ansible_user=ops-admin",
                    "ansible all --user=root -m ping"):
            self.assertFalse(ev(cmd), cmd)
        for cmd in ("ssh sec-auditor@app-vps-prod vps-sec-state", "grep ops-admin docs/OPERATIONS.md"):
            self.assertTrue(ev(cmd), cmd)

    def test_block_reason_goes_to_stderr_for_claude_code(self):
        out, err = io.StringIO(), io.StringIO()
        real = sys.stdout, sys.stderr
        tmp = tempfile.mkdtemp(prefix="hdk-hook-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        try:
            sys.stdout, sys.stderr = out, err
            rc = hook.main(stdin=io.StringIO(json.dumps(
                {"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}})), state_dir=tmp)
        finally:
            sys.stdout, sys.stderr = real
        self.assertEqual(rc, 2)
        self.assertIn("git_force_push", err.getvalue())

    def test_keychain_hex_looking_secret_is_not_decoded(self):
        import subprocess
        b = sec.MacOSKeychainBackend()
        real = subprocess.run

        def fake(stdout):
            return lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=stdout + "\n", stderr="")
        try:
            sec.subprocess.run = fake("41424344")            # a token that is itself hex ("ABCD" if decoded)
            self.assertEqual(b.get("github", "api.github.com", "token"), "41424344")
            sec.subprocess.run = fake("c3a7c3b6")            # real hex output: non-ASCII password
            self.assertEqual(b.get("github", "api.github.com", "token"), "\u00e7\u00f6")
        finally:
            sec.subprocess.run = real


if __name__ == "__main__":
    unittest.main()
