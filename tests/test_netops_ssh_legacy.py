"""Per-host legacy SSH: finding the switches that need it, and explaining failures."""

import contextlib
import io
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import netops_core as netops

ROOT = Path(__file__).resolve().parents[1]

MODERN = "debug1: Server host key: ssh-ed25519 SHA256:modernkey\nHost key verification failed.\n"
REFUSED = "Unable to negotiate with 192.0.2.7 port 22: no matching key exchange method found. Their offer: diffie-hellman-group14-sha1\n"
LEGACY_OK = "debug1: Server host key: ssh-rsa SHA256:oldkey\nHost key verification failed.\n"
TIMEOUT = "debug1: connect to address 192.0.2.9 port 22: Connection timed out\n"


class LegacySshTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        base = Path(self.temp.name)
        self.env = mock.patch.dict(os.environ, {
            "NETOPS_CONFIG_DIR": str(base / "config"), "NETOPS_CACHE_DIR": str(base / "cache"),
            "NETOPS_STATE_DIR": str(base / "state"), "NETOPS_DATA_DIR": str(base / "data"),
            "NETOPS_SQLITE_DB": str(base / "cache" / "netops.sqlite3"), "NETOPS_BACKUP_DIR": str(base / "backups"),
            "NETOPS_PROGRESS": "0",
        }, clear=False)
        self.env.start()
        self.app = netops.App(ROOT)
        for ip, name in (("192.0.2.7", "SITE-A-OLD-SW01"), ("192.0.2.8", "SITE-A-NEW-SW01"), ("192.0.2.9", "SITE-A-DARK-SW01")):
            self.app.state.execute("INSERT INTO devices(ip,hostname,platform,model,serial,mac,source,last_seen,status) VALUES(?,?,?,?,?,?,?,?,?)",
                                   (ip, name, "Cisco IOS", "C2960", "", "", "SSH", int(time.time()), "ONLINE"))
        self.calls = []

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def fake_ssh(self, command, **kwargs):
        self.calls.append(command)
        if command[:2] == ["ssh", "-Q"]:
            return subprocess.CompletedProcess(command, 0, "diffie-hellman-group14-sha1\nssh-rsa\naes128-cbc\nhmac-sha1\n", "")
        host = command[-2].split("@")[1]
        legacy = any(str(part).startswith("KexAlgorithms=+") for part in command)
        text = {"192.0.2.8": MODERN, "192.0.2.9": TIMEOUT}.get(host) or (LEGACY_OK if legacy else REFUSED)
        return subprocess.CompletedProcess(command, 255, "", text)

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out), mock.patch("subprocess.run", self.fake_ssh):
            code = self.app.dispatch([*args, "--plain", "--no-color"])
        return code, out.getvalue()

    def test_the_probe_never_reaches_authentication(self):
        with mock.patch("subprocess.run", self.fake_ssh):
            result = self.app.ssh_negotiation("192.0.2.7")
        self.assertEqual((result["state"], result["offer"]), ("negotiation-failed", "diffie-hellman-group14-sha1"))
        probe = next(call for call in self.calls if call[0] == "ssh" and call[1] == "-v")
        self.assertIn("StrictHostKeyChecking=yes", probe)
        self.assertIn("UserKnownHostsFile=/dev/null", probe)
        self.assertIn("BatchMode=yes", probe)

    def test_scan_finds_only_the_hosts_that_need_legacy_and_confirm_records_them(self):
        code, output = self.run_cli("device", "trust", "legacy", "scan")
        self.assertEqual(code, netops.CONFIRM_REQUIRED, output)
        self.assertIn("1 modern, 1 needs legacy, 1 unreachable", output)
        self.assertFalse(self.app.legacy_ssh_hosts_file().exists())
        code, output = self.run_cli("device", "trust", "legacy", "scan", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertEqual(list(self.app.legacy_ssh_hosts()), ["192.0.2.7"])
        self.assertIn("offers diffie-hellman-group14-sha1", self.app.legacy_ssh_hosts()["192.0.2.7"])
        self.assertEqual(self.app.legacy_ssh_hosts_file().stat().st_mode & 0o777, 0o600)
        events = self.app.state.rows("SELECT action FROM audit_events WHERE event_type='ssh_legacy'")
        self.assertEqual([row["action"] for row in events], ["device-trust-legacy-add"])
        code, output = self.run_cli("device", "trust", "legacy")
        self.assertIn("SITE-A-OLD-SW01", output)
        code, output = self.run_cli("device", "trust", "legacy", "remove", "SITE-A-OLD-SW01", "--confirm")
        self.assertEqual(code, netops.SUCCESS, output)
        self.assertEqual(self.app.legacy_ssh_hosts(), {})

    def test_a_changed_host_key_is_not_added(self):
        known = Path(self.app.paths.ssh_known_hosts_file)
        known.parent.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(type(self.app), "_known_host_rows", lambda self, targets=(): [{"host": "192.0.2.7", "fingerprint": "SHA256:different"}]):
            code, output = self.run_cli("device", "trust", "legacy", "scan", "SITE-A-OLD-SW01", "--confirm")
        self.assertIn("its host key changed; it is not added", output)
        self.assertEqual(self.app.legacy_ssh_hosts(), {})

    def test_failures_are_explained(self):
        with mock.patch("subprocess.run", self.fake_ssh):
            self.assertIn("offers only diffie-hellman-group14-sha1; fix: netrune device trust legacy scan --confirm",
                          self.app.explain_ssh_failure("192.0.2.7", "SSH transport failed (exit 255)"))
            self.assertIn("reached the login prompt", self.app.explain_ssh_failure("192.0.2.8", ""))
            self.assertIn("no SSH answer (connect to address 192.0.2.9 port 22: Connection timed out)",
                          self.app.explain_ssh_failure("192.0.2.9", ""))
        self.assertIn("login refused", self.app.explain_ssh_failure("192.0.2.8", "Permission denied (password)"))
        self.assertIn("platform unknown", self.app.explain_ssh_failure("192.0.2.8", "", platform="Unknown"))

    def test_a_failed_backup_is_recorded_with_its_reason(self):
        with mock.patch.object(self.app, "capture", lambda *a, **k: (1, "", "")), \
                mock.patch.object(self.app, "vault_session_scope", lambda opts, minutes=30, desktop_prompt=False: contextlib.nullcontext(False)), \
                mock.patch("subprocess.run", self.fake_ssh):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = self.app.dispatch(["backup", "run", "--all", "--json"])
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["counts"]["failed"], 3)
        rows = self.app.state.rows("SELECT device_ip,status,message FROM backup_history ORDER BY device_ip")
        self.assertEqual([row["status"] for row in rows], ["failed"] * 3)
        self.assertIn("trust legacy scan", rows[0]["message"])
        self.assertTrue(any(item["kind"] == "backup" for item in self.app.attention_payload()["items"]))


if __name__ == "__main__":
    unittest.main()
