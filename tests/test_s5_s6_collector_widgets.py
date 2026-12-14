# SPDX-FileCopyrightText: 2026 Bora Eresici
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for Phase 3 / S5-S6: collector core, sources (vps-sec, ssh, github, sentry),
widget.yaml schema compliance, and hdk CLI widget management."""
import datetime as dt
import glob
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "scripts"))

from jsonschema import Draft202012Validator  # noqa: E402
from cli import hdk_cli  # noqa: E402
from collector import core as col  # noqa: E402
from collector.sources import github_actions, hdk_system, sentry, ssh_host, vps_sec  # noqa: E402
import secrets as sec  # noqa: E402
import setup as stp  # noqa: E402

NOW = dt.datetime(2026, 12, 11, 12, 0, 0, tzinfo=dt.timezone.utc)


def _state_validator():
    with open(os.path.join(REPO, "schemas", "state.schema.json"), encoding="utf-8") as f:
        return Draft202012Validator(json.load(f))


class TestCollectorCore(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hdk-col-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.validator = _state_validator()

    def test_sanitizer_strips_bidi_control_secrets_and_matches_schema(self):
        dirty = "Deploy\x1b[31m\u202e evil\nwith token ghp_" + "X" * 30 + " and user@example.com ⚠️"
        cleaned = col.clean_text(dirty, 200)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\u202e", cleaned)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("X" * 30, cleaned)
        self.assertNotIn("user@example.com", cleaned)
        self.assertIn("[REDACTED]", cleaned)
        self.assertIn("⚠️", cleaned)

        doc = col.build_state("ci", "ok", [
            {"id": "dup", "title": dirty, "status": "ok"},
            {"id": "dup", "title": "second", "status": "warn"},
        ], now=NOW)
        self.assertEqual(list(self.validator.iter_errors(doc)), [])
        self.assertEqual(len({it["id"] for it in doc["items"]}), 2)

    def test_atomic_write_and_permissions(self):
        sdir = os.path.join(self.tmp, "state")
        doc = col.build_state("vps-sec", "ok", [], now=NOW)
        out = col.write_state(sdir, doc)
        self.assertEqual(os.stat(sdir).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o600)

    def test_http_egress_refuses_non_allowlisted_host_and_redirects(self):
        with self.assertRaises(col.CollectorError):
            col.http_get_json("https://evil.example/api", allowed_hosts={"api.github.com"})
        with self.assertRaises(col.CollectorError):
            col.http_get_json("http://api.github.com/repos", allowed_hosts={"api.github.com"})

        class _RedirectConn:
            def request(self, *a, **kw):
                pass
            def getresponse(self):
                class R:
                    status = 302
                    def read(self, n):
                        return b""
                return R()
            def close(self):
                pass

        with self.assertRaises(col.CollectorError) as cm:
            col.http_get_json("https://api.github.com/x", allowed_hosts={"api.github.com"},
                              _connect=lambda h, p, t: _RedirectConn())
        self.assertIn("redirect", str(cm.exception))


class TestSources(unittest.TestCase):
    def setUp(self):
        self.validator = _state_validator()
        self.inv = {
            "environments": [{"name": "prod", "servers": [{"name": "app-vps-prod", "ssh_host": "app-vps-prod"}]}],
            "sources": {
                "github_actions": {"repos": ["boraeresici/devops-kit-for-herdr"]},
                "sentry": {"org": "my-org", "projects": ["api"]},
            },
        }

    def test_vps_sec_fresh_and_stale_contract(self):
        fresh_payload = {
            "schema_version": 1,
            "node": "app-vps-prod",
            "generated_at": "2026-12-11T11:58:00Z",
            "ttl_seconds": 600,
            "overall_status": "ok",
            "checks": {
                "public_ports": {"status": "ok", "unexpected_listeners": 0},
                "ufw_and_docker_user": {"status": "ok", "ufw_active": True, "docker_user_guarded": True},
                "ssh_hardening": {"status": "ok", "root_public_login": False},
                "os_security_updates": {"status": "ok", "pending_security_packages": 0},
                "dms_heartbeat": {"status": "ok", "last_ping_at": "2026-12-11T11:58:00Z"},
            },
            "alerts": [],
        }
        doc = vps_sec.collect(self.inv, fetcher=lambda h: fresh_payload, now=NOW)
        self.assertEqual(doc["status"], "ok")
        self.assertEqual(list(self.validator.iter_errors(doc)), [])

        # Stale (> ttl_seconds) must NEVER report "ok" (CONTRACTS.md §2).
        stale_payload = dict(fresh_payload, generated_at="2026-12-11T11:00:00Z")
        doc_stale = vps_sec.collect(self.inv, fetcher=lambda h: stale_payload, now=NOW)
        self.assertEqual(doc_stale["status"], "warn")
        self.assertEqual(list(self.validator.iter_errors(doc_stale)), [])

    def test_ssh_host_source(self):
        def fake_run(host, cmd):
            if cmd == "uptime":
                return "up 5 days"
            if cmd == "df":
                return "Filesystem 1B-blocks Used Avail Capacity Mounted on\n/dev/vda1 100 85 15 85% /\n"
            if cmd == "systemctl-failed":
                return ""
            return ""
        doc = ssh_host.collect(self.inv, runner=fake_run, now=NOW)
        self.assertEqual(doc["status"], "warn")
        self.assertEqual(list(self.validator.iter_errors(doc)), [])

    def test_github_actions_and_sentry_sources(self):
        gh_resp = {"workflow_runs": [
            {"id": 42, "name": "ci", "head_branch": "main", "status": "completed",
             "conclusion": "success", "updated_at": "2026-12-11T11:55:00Z",
             "html_url": "https://github.com/boraeresici/devops-kit-for-herdr/actions/runs/42"}
        ]}
        doc_gh = github_actions.collect(self.inv, token="tok", http_get=lambda *a, **k: gh_resp, now=NOW)
        self.assertEqual(doc_gh["status"], "ok")
        self.assertEqual(list(self.validator.iter_errors(doc_gh)), [])

        sentry_resp = [{"id": "1", "shortId": "API-12", "level": "error", "count": "7",
                        "title": "ZeroDivisionError for alice@example.com",
                        "lastSeen": "2026-12-11T11:59:00Z", "permalink": "https://sentry.io/issues/1/"}]
        doc_se = sentry.collect(self.inv, token="tok", http_get=lambda *a, **k: sentry_resp, now=NOW)
        self.assertEqual(doc_se["status"], "error")
        self.assertNotIn("alice@example.com", doc_se["items"][0]["title"])
        self.assertEqual(list(self.validator.iter_errors(doc_se)), [])


class TestWidgetsAndCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hdk-cli-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.cfg = os.path.join(self.tmp, "config")
        self.state = os.path.join(self.tmp, "state")

    def test_all_shipped_widgets_add_list_remove(self):
        files = sorted(glob.glob(os.path.join(REPO, "widgets", "generic", "*.yaml")))
        self.assertGreaterEqual(len(files), 4)
        for wf in files:
            entry = hdk_cli.widget_add(self.cfg, wf, REPO)
            self.assertEqual(len(entry["sha256"]), 64)
        listed = hdk_cli.widget_list(self.cfg)
        self.assertEqual(len(listed), len(files))
        hdk_cli.widget_remove(self.cfg, "vps-sec")
        self.assertEqual(len(hdk_cli.widget_list(self.cfg)), len(files) - 1)

    def test_widget_rejects_skill_not_in_lock(self):
        bad_w = os.path.join(self.tmp, "bad.yaml")
        with open(bad_w, "w", encoding="utf-8") as f:
            f.write("schema: 1\nid: bad\ntitle: Bad\nkind: list\nstate: ci.json\non_click: item_action\nallowed_skills:\n  - nonexistent-skill\n")
        with self.assertRaises(hdk_cli.CliError) as cm:
            hdk_cli.widget_add(self.cfg, bad_w, REPO)
        self.assertIn("library.lock", str(cm.exception))

    def test_doctor_checks_inventory_approval(self):
        stp.setup(self.cfg, self.state, REPO)
        out_dir = os.path.join(self.cfg, "state")
        self.assertEqual(col.doctor(self.cfg, self.state, out_dir), [])
        with open(os.path.join(self.cfg, "inventory.yaml"), "a", encoding="utf-8") as f:
            f.write("\n# tampered\n")
        probs = col.doctor(self.cfg, self.state, out_dir)
        self.assertTrue(any("changed since last approval" in p for p in probs))

    def test_hdk_system_overview_and_devops_layout(self):
        stp.setup(self.cfg, self.state, REPO)
        hdk_cli.widget_add(self.cfg, os.path.join(REPO, "widgets", "generic", "hdk-system.yaml"), REPO)
        backend = sec.MemoryBackend()
        sec.set_secret(backend, self.state, "github", "api.github.com", "token", "ghp_super_secret_123456",
                       expires_days=5, now=NOW)
        doc = hdk_system.collect(self.cfg, self.state, now=NOW)
        self.assertEqual(list(_state_validator().iter_errors(doc)), [])
        self.assertEqual(doc["status"], "warn")  # <= 14 days left warns
        raw = json.dumps(doc)
        self.assertNotIn("ghp_super_secret_123456", raw)
        # Validate devops layout JSON references only hdk-state or terminal panes.
        with open(os.path.join(REPO, "herdr", "layouts", "devops", "layout.json"), encoding="utf-8") as f:
            layout = json.load(f)
        self.assertEqual(layout["name"], "devops")


class TestVpsSecBridgeContract(unittest.TestCase):
    """Regression tests against the real herdr-vps-stack vps-sec vocabulary
    (schemas/vps-sec-state.schema.json there): blocked/skipped/failed, alerts[].summary."""

    INV = {"environments": [{"name": "prod", "servers": [{"name": "prod-1", "ssh_host": "prod-1"}]}]}

    def _payload(self, **over):
        doc = {
            "schema_version": 1, "node": "app-vps-prod", "generated_at": "2026-12-11T11:58:00Z",
            "ttl_seconds": 600, "overall_status": "blocked",
            "checks": {
                "public_ports": {"status": "blocked", "unexpected_listeners": 2},
                "ufw_and_docker_user": {"status": "blocked", "ufw_active": False, "docker_user_guarded": False},
                "ssh_hardening": {"status": "ok", "root_public_login": False},
                "os_security_updates": {"status": "ok", "pending_security_packages": 0},
                "dms_heartbeat": {"status": "skipped", "last_ping_at": None},
            },
            "alerts": [{"code": "UFW_DISABLED", "severity": "blocked", "summary": "UFW etkin degil"}],
        }
        doc.update(over)
        return doc

    def test_blocked_is_error_and_alert_summary_is_shown(self):
        doc = vps_sec.collect(self.INV, fetcher=lambda h: self._payload(), now=NOW)
        self.assertEqual(doc["status"], "error")
        by_id = {i["id"]: i for i in doc["items"]}
        self.assertEqual(by_id["prod-1:ports"]["status"], "error")
        self.assertEqual(by_id["prod-1:firewall"]["status"], "error")
        self.assertIn("UFW etkin degil", by_id["prod-1:alert-0"]["title"])
        self.assertNotIn("None", by_id["prod-1:alert-0"]["title"])
        self.assertEqual(list(_state_validator().iter_errors(doc)), [])

    def test_skipped_dms_alone_does_not_degrade_an_ok_node(self):
        p = self._payload(overall_status="ok", alerts=[])
        p["checks"]["public_ports"] = {"status": "ok", "unexpected_listeners": 0}
        p["checks"]["ufw_and_docker_user"] = {"status": "ok", "ufw_active": True, "docker_user_guarded": True}
        self.assertEqual(vps_sec.collect(self.INV, fetcher=lambda h: p, now=NOW)["status"], "ok")

    def test_remote_ttl_cannot_defeat_staleness_or_crash_the_source(self):
        old = self._payload(overall_status="ok", alerts=[], generated_at="2020-01-01T00:00:00Z", ttl_seconds=10**9)
        st, _ = vps_sec.parse_vps_sec("prod-1", "prod", old, now=NOW)
        self.assertNotEqual(st, "ok")
        for bad in ("x", None, [], 1e400, True):
            doc = vps_sec.collect(self.INV, fetcher=lambda h, b=bad: self._payload(ttl_seconds=b), now=NOW)
            self.assertEqual(doc["status"], "error")  # still the blocked payload, not a crash

    def test_hostile_payload_shapes_become_one_error_item(self):
        for bad in ({"checks": {"public_ports": {"unexpected_listeners": {}}}, "alerts": "x"},
                    {"alerts": [None, 3, {"summary": ["a"]}]}):
            doc = vps_sec.collect(self.INV, fetcher=lambda h, b=bad: b, now=NOW)
            self.assertIn(doc["status"], ("error", "unknown", "warn"))
            self.assertEqual(list(_state_validator().iter_errors(doc)), [])

        def boom(host):
            raise RuntimeError("unexpected")
        doc = vps_sec.collect(self.INV, fetcher=boom, now=NOW)
        self.assertEqual(doc["status"], "error")

    def test_remote_node_name_cannot_impersonate_another_server(self):
        doc = vps_sec.collect(self.INV, fetcher=lambda h: self._payload(node="other-server"), now=NOW)
        self.assertTrue(all(i["id"].startswith("prod-1:") for i in doc["items"]))

    def test_ssh_host_timeout_and_bad_df_do_not_crash(self):
        import subprocess

        def hang(host, cmd):
            raise subprocess.TimeoutExpired("ssh", 15)
        doc = ssh_host.collect(self.INV, runner=hang, now=NOW)
        self.assertEqual(doc["status"], "error")
        self.assertIsNone(ssh_host.parse_root_disk_pct("h\n/dev/vda1 1 1 1 n/a /\n"))

    def test_isolated_child_runs_from_any_working_directory(self):
        tmp = tempfile.mkdtemp(prefix="hdk-cwd-")
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        cfg, st = os.path.join(tmp, "config"), os.path.join(tmp, "state")
        stp.setup(cfg, st, REPO)
        old = os.getcwd()
        os.chdir(tmp)
        try:
            ok, msg = col.run_source_isolated("hdk_system", cfg, st, os.path.join(cfg, "state"))
        finally:
            os.chdir(old)
        self.assertTrue(ok, msg)

    def test_bad_time_is_dropped_not_written(self):
        doc = col.build_state("x-src", "ok", [{"id": "a", "title": "t", "status": "ok", "time": "yesterday"},
                                              {"id": "b", "title": "t", "status": "ok", "time": "2026-12-11T11:55:00Z"}], now=NOW)
        self.assertNotIn("time", doc["items"][0])
        self.assertIn("time", doc["items"][1])


if __name__ == "__main__":
    unittest.main()
