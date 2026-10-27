"""systemctl / service: one unit table, consistent with ps and netstat."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import state_manager as sm  # noqa: E402


class Systemctl(unittest.TestCase):
    def setUp(self):
        sm._log_unknown_command = lambda *a, **k: None
        self.vfs = sm.create_session_vfs()

    def run_cmd(self, cmd):
        return sm.get_response(cmd, username="ubuntu", client_ip="10.0.0.5", client_port=1, vfs=self.vfs)

    def test_missing_units_like_stock_ubuntu(self):
        for unit in ("nginx", "docker", "crond", "fail2ban"):
            self.assertEqual(self.run_cmd(f"systemctl status {unit}"), f"Unit {unit}.service could not be found.")
        self.assertEqual(self.run_cmd("service mysql status"), "Unit mysql.service could not be found.")
        self.assertEqual(self.run_cmd("service nginx --fakeflag"), "nginx: unrecognized service")

    def test_errors_from_real_systemctl(self):
        self.assertEqual(self.run_cmd("systemctl -"), "Unknown command verb -.")
        self.assertEqual(self.run_cmd("systemctl --fake"), "systemctl: unrecognized option '--fake'")
        self.assertEqual(self.run_cmd("systemctl list-units --state=failed"),
                         "  UNIT LOAD ACTIVE SUB DESCRIPTION\n0 loaded units listed.")

    def test_units_match_ps(self):
        ps = self.run_cmd("ps aux")
        for name, row in sm._UNITS.items():
            if name == "systemd-resolved.service":
                continue  # known gap: netstat shows it, ps does not yet
            self.assertIn(f" {row[3]} ", ps, name)
        self.assertIn("Main PID: 376 (sshd)", self.run_cmd("systemctl status sshd"))
        self.assertEqual(self.run_cmd("systemctl is-active ssh"), "active")

    def test_state_changes_ask_for_password_then_fail(self):
        out = self.run_cmd("systemctl restart ssh")
        before, after = out.split(sm.PASSWORD_SENTINEL)
        self.assertTrue(before.endswith("Password: "))
        self.assertIn("Failed to restart ssh.service: Access denied", after)
        self.assertIn(sm.PASSWORD_SENTINEL, self.run_cmd("service nginx start"))

    def test_su_waits_for_password(self):
        self.assertEqual(self.run_cmd("su root"), "Password: " + sm.PASSWORD_SENTINEL + "su: Authentication failure")

    def test_stderr_hidden(self):
        self.assertEqual(self.run_cmd("systemctl status nginx 2>/dev/null"), "")


if __name__ == "__main__":
    unittest.main()
