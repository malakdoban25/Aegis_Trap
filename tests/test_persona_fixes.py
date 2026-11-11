"""PERSONA_ISSUES section 12 fixes: ln, ps --sort, rsyslogd, /proc, /tmp modes, seeded keys."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Honeypot"))

import state_manager as sm  # noqa: E402

sm._log_unknown_command = lambda *a, **k: None
sm._log_net_request = lambda *a, **k: None


class Shell:
    def __init__(self):
        self.vfs = sm.create_session_vfs()

    def __call__(self, line):
        return sm.get_response(line, username="ubuntu", client_ip="10.0.0.5",
                               client_port=50000, vfs=self.vfs)

    @property
    def status(self):
        return self.vfs.last_status


class Links(unittest.TestCase):
    def test_history_to_dev_null(self):
        sh = Shell()
        self.assertEqual(sh("ln -sf /dev/null ~/.bash_history"), "")
        self.assertRegex(sh("ls -la ~ | grep bash_history"),
                         r"^lrwxrwxrwx 1 ubuntu ubuntu +9 .* \.bash_history -> /dev/null$")
        sh("echo secret >> ~/.bash_history")
        self.assertEqual(sh("cat ~/.bash_history"), "")
        self.assertEqual(sh("[ -L ~/.bash_history ] && echo link"), "link")

    def test_symlink_reads_target_and_errors(self):
        sh = Shell()
        sh("ln -s /etc/hostname /tmp/h")
        self.assertEqual(sh("cat /tmp/h"), "ip-172-31-37-204")
        self.assertEqual(sh("ln -s /etc/hostname /tmp/h"), "ln: failed to create symbolic link '/tmp/h': File exists")
        self.assertEqual(sh.status, 1)
        self.assertEqual(sh("ln -s /x /etc/y"), "ln: failed to create symbolic link '/etc/y': Permission denied")
        self.assertEqual(sh("ln /etc/shadow /tmp/s"),
                         "ln: failed to create hard link '/tmp/s' => '/etc/shadow': Operation not permitted")
        sh("rm /tmp/h")
        self.assertIn("No such file", sh("ls -l /tmp/h"))


class Processes(unittest.TestCase):
    def test_rsyslogd_everywhere(self):
        sh = Shell()
        self.assertIn("syslog       384", sh("ps aux"))
        self.assertEqual(sh("pgrep -a rsyslogd"), "384 /usr/sbin/rsyslogd -n -iNONE")
        self.assertIn("|-rsyslogd---3*[{rsyslogd}]", sh("pstree"))
        self.assertIn("rsyslog.service - System Logging Service", sh("systemctl status rsyslog"))
        self.assertEqual(sh("killall -9 rsyslogd"), "rsyslogd(384): Operation not permitted")

    def test_ps_sort(self):
        sh = Shell()
        rows = sh("ps -eo pid,rss --sort=-rss").split("\n")[1:4]
        self.assertEqual([r.split()[0] for r in rows], ["457", "1166", "1151"])  # snapd, ssm worker, ssm agent (2026-11-11)
        self.assertTrue(sh("ps aux --sort=bogus").startswith("error: unknown sort specifier"))


class Files(unittest.TestCase):
    def test_proc_and_tmp(self):
        sh = Shell()
        self.assertEqual(sh("cat /proc/1/cgroup"), "0::/init.scope")
        self.assertEqual(sh("echo 0 > /proc/sys/kernel/nmi_watchdog"),
                         "-bash: /proc/sys/kernel/nmi_watchdog: Permission denied")
        self.assertEqual(sh("mkdir /tmp/.ICE-unix/.x"), "")
        self.assertIn("drwx------ 2 root root", sh("ls -la /tmp | grep snap-private"))

    def test_seeded_keys_are_well_formed(self):
        sh = Shell()
        self.assertTrue(sh("ssh-keygen -l -f ~/.ssh/authorized_keys").startswith("2048 SHA256:"))
        self.assertTrue(sh("ssh-keygen -l -f ~/.ssh/id_rsa").startswith("3072 SHA256:"))
        self.assertEqual(sh("cat ~/.ssh/authorized_keys"), Shell()("cat ~/.ssh/authorized_keys"))  # same every session


if __name__ == "__main__":
    unittest.main()
