"""top (from persona ps/free/uptime) and /etc/ssh/sshd_config (PERSONA_ISSUES 6.1, 6.2)."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import state_manager as sm  # noqa: E402

HANG = "\x00__HANG__\x00"
HEADER = "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"


class Base(unittest.TestCase):
    def setUp(self):
        sm._log_unknown_command = lambda *a, **k: None
        sm._log_net_request = lambda *a, **k: None
        self.vfs = sm.create_session_vfs()

    def run_cmd(self, cmd):
        return sm.get_response(cmd, username="ubuntu", client_ip="185.234.219.72", client_port=63606, vfs=self.vfs)


class Top(Base):
    def test_batch_frame_agrees_with_other_tools(self):
        lines = self.run_cmd("top -bn1").split("\n")
        self.assertTrue(lines[0].startswith("top - "))
        self.assertIn("load average: 0.00, 0.01, 0.05", lines[0])
        self.assertEqual(lines[1], "Tasks:  22 total,   1 running,  21 sleeping,   0 stopped,   0 zombie")
        self.assertEqual(lines[3], "MiB Mem :   1910.5 total,    892.6 free,    210.3 used,    807.7 buff/cache")
        self.assertEqual(lines[4], "MiB Swap:      0.0 total,      0.0 free,      0.0 used.   1526.2 avail Mem ")
        self.assertEqual(lines[6], HEADER)
        # same processes as ps, in PID order; top takes the PID ps gives itself (612)
        ps_pids = [ln.split()[1] for ln in self.run_cmd("ps aux").split("\n")[1:]]
        top_pids = [ln.split()[0] for ln in lines[7:]]
        self.assertEqual(top_pids, ps_pids)
        self.assertTrue(next(ln for ln in lines[7:] if ln.split()[0] == "612").rstrip().endswith(" top"))

    def test_columns_line_up_with_header(self):
        for ln in self.run_cmd("top -bn1").split("\n")[7:]:
            self.assertEqual(ln.index(" COMMAND") if ln == HEADER else len(ln.rsplit(" ", 1)[0]),
                             HEADER.index(" COMMAND"))

    def test_pipes_filters_and_options(self):
        self.assertEqual(len(self.run_cmd("top -bn1 | head -5").split("\n")), 5)
        self.assertEqual(self.run_cmd("top -b -n 1 | grep -c sshd"), "3")
        self.assertEqual(self.run_cmd("top -bn2 -d 1").count("top - "), 2)
        users = {ln.split()[1] for ln in self.run_cmd("top -bn1 -u ubuntu").split("\n")[7:]}
        self.assertEqual(users, {"ubuntu"})
        self.assertIn(" /sbin/init", self.run_cmd("top -bcn1 -p 1"))
        self.assertEqual(self.run_cmd("which top"), "/usr/bin/top")

    def test_interactive_waits_and_errors(self):
        self.assertTrue(self.run_cmd("top").endswith(HANG))
        self.assertFalse(self.run_cmd("top -n 1").endswith(HANG))
        self.assertTrue(self.run_cmd("top -z").startswith("top: unknown option 'z'"))
        self.assertEqual(self.run_cmd("top -v"), "  procps-ng 3.3.17")


class SshdConfig(Base):
    def test_cat_and_grep_agree(self):
        text = self.run_cmd("cat /etc/ssh/sshd_config")
        self.assertIn("PermitRootLogin prohibit-password", text)
        self.assertEqual(self.run_cmd("cat /etc/ssh/sshd_config | grep -i permitroot"),
                         "PermitRootLogin prohibit-password")
        self.assertIn("/etc/ssh/sshd_config:PermitRootLogin", self.run_cmd("grep -r PermitRoot /etc/ssh"))


if __name__ == "__main__":
    unittest.main()
