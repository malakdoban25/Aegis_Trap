"""Process tools (pgrep/pidof/pkill/kill) and sockets (netstat/ss) agree with ps."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import state_manager as sm  # noqa: E402

CLIENT = ("185.234.219.72", 63606)


class Processes(unittest.TestCase):
    def setUp(self):
        sm._log_unknown_command = lambda *a, **k: None
        self.vfs = sm.create_session_vfs()

    def run_cmd(self, cmd):
        return sm.get_response(cmd, username="ubuntu", client_ip=CLIENT[0], client_port=CLIENT[1], vfs=self.vfs)

    def test_pids_match_ps(self):
        ps = self.run_cmd("ps aux")
        for pid in self.run_cmd("pgrep -f .").split():
            self.assertRegex(ps, rf"\s{pid}\s", pid)
        self.assertEqual(self.run_cmd("pidof sshd"), "538 501 376")
        self.assertEqual(self.run_cmd("echo $$"), "539")

    def test_real_error_texts(self):
        self.assertEqual(self.run_cmd("kill"), sm._KILL_USAGE)
        self.assertEqual(self.run_cmd("kill -9 1"), "-bash: kill: (1) - Operation not permitted")
        self.assertEqual(self.run_cmd("kill -SIGINVALID 1234"), "-bash: kill: SIGINVALID: invalid signal specification")
        self.assertEqual(self.run_cmd("kill -"), "-bash: kill: : invalid signal specification")
        self.assertEqual(self.run_cmd("pgrep"), "pgrep: no matching criteria specified\n"
                                                "Try `pgrep --help' for more information.")
        self.assertTrue(self.run_cmd("pgrep --invalid").startswith("pgrep: unrecognized option '--invalid'\n"))

    def test_root_processes_cannot_be_killed(self):
        self.assertEqual(self.run_cmd("pkill cron"), "pkill: killing pid 382 failed: Operation not permitted")
        self.assertEqual(self.run_cmd("kill $(pgrep cron)"), "-bash: kill: (382) - Operation not permitted")
        self.assertEqual(self.run_cmd("kill -9 $(pgrep xmrig) 2>/dev/null"), "")

    def test_killing_own_session_ends_it(self):
        self.assertTrue(self.run_cmd("kill -9 $$").endswith(sm.EXIT_SENTINEL))
        self.assertTrue(self.run_cmd("pkill -9 bash").endswith(sm.EXIT_SENTINEL))
        self.assertEqual(self.run_cmd("kill $$"), "")  # interactive bash ignores SIGTERM


class Sockets(unittest.TestCase):
    def setUp(self):
        sm._log_unknown_command = lambda *a, **k: None
        self.vfs = sm.create_session_vfs()

    def run_cmd(self, cmd):
        return sm.get_response(cmd, username="ubuntu", client_ip=CLIENT[0], client_port=CLIENT[1], vfs=self.vfs)

    def test_non_root_sees_no_foreign_pids(self):
        out = self.run_cmd("netstat -tulnp")
        self.assertTrue(out.startswith(sm._NETSTAT_NOTE))
        self.assertNotIn("376/", out)
        self.assertNotIn("pid=376", self.run_cmd("ss -tlnp"))
        self.assertNotIn(sm._NETSTAT_NOTE, self.run_cmd("netstat -tulpn 2>/dev/null"))

    def test_attackers_own_connection_is_listed(self):
        self.assertIn(f"172.31.37.204:22        {CLIENT[0]}:{CLIENT[1]}    ESTABLISHED",
                      self.run_cmd("netstat -an"))
        self.assertIn(f"{CLIENT[0]}:{CLIENT[1]}", self.run_cmd("ss -tn"))

    def test_listening_ports_match_curl(self):
        listening = self.run_cmd("ss -tlnH")
        self.assertIn("0.0.0.0:22", listening)
        self.assertNotIn(":8080", listening)

    def test_real_error_texts(self):
        self.assertEqual(self.run_cmd("netstat --protocol=invalid"), "Unknown address family `invalid'.")
        self.assertTrue(self.run_cmd("netstat -zzz").startswith("netstat: invalid option -- 'z'\nusage: netstat"))
        self.assertTrue(self.run_cmd("ss -abcxyz").startswith("ss: invalid option -- 'c'\n"))
        self.assertEqual(self.run_cmd("ss -"), 'Error: an inet prefix is expected rather than "-".\n'
                                               "Cannot parse dst/src address.")


if __name__ == "__main__":
    unittest.main()
