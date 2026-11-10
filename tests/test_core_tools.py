"""coreutils and other one-liners on the VFS (Honeypot/core_tools.py, Batch C)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Honeypot"))

import state_manager as sm  # noqa: E402
import sys_tools  # noqa: E402

sm._log_unknown_command = lambda *a, **k: None
sm._log_net_request = lambda *a, **k: None


class Shell:
    def __init__(self, user="ubuntu"):
        self.vfs = sm.create_session_vfs()
        self.user = user

    def __call__(self, line):
        return sm.get_response(line, username=self.user, client_ip="10.0.0.5",
                               client_port=50000, vfs=self.vfs)

    @property
    def status(self):
        return self.vfs.last_status

    @property
    def wait(self):
        return self.vfs.wait_seconds


class Paths(unittest.TestCase):
    def test_basename_dirname(self):
        sh = Shell()
        self.assertEqual(sh("basename /etc/passwd"), "passwd")
        self.assertEqual(sh("basename /tmp/x.sh .sh"), "x")
        self.assertEqual(sh("dirname /etc/ssh/sshd_config"), "/etc/ssh")
        self.assertEqual(sh("dirname file"), ".")
        self.assertIn("missing operand", sh("basename"))
        self.assertEqual(sh.status, 1)

    def test_readlink_realpath(self):
        sh = Shell()
        sh("ln -s /etc/passwd /tmp/pw")
        self.assertEqual(sh("readlink /tmp/pw"), "/etc/passwd")
        self.assertEqual(sh("readlink /etc/passwd"), "")
        self.assertEqual(sh.status, 1)
        self.assertEqual(sh("readlink -f ~/.bashrc"), "/home/ubuntu/.bashrc")
        self.assertEqual(sh("cd /tmp; realpath ../etc"), "/etc")
        self.assertEqual(sh("realpath /nope/x"), "realpath: /nope/x: No such file or directory")


class Filters(unittest.TestCase):
    def test_line_filters_in_pipes(self):
        sh = Shell()
        self.assertEqual(sh("head -2 /etc/passwd | tac").splitlines()[0][:6], "daemon")
        self.assertEqual(sh("echo hello | rev"), "olleh")
        self.assertEqual(sh("nl /etc/hostname"), "     1\tip-172-31-37-204")
        self.assertEqual(sh("cut -d: -f1 /etc/passwd | head -3 | paste -sd,"), "root,daemon,bin")
        self.assertEqual(sh("echo abcdefghij | fold -w 4"), "abcd\nefgh\nij")
        self.assertEqual(sh("printf 'b c\\na bb\\n' | column -t"), "b  c\na  bb")
        self.assertEqual(sh("yes | head -2"), "y\ny")
        self.assertEqual(sh("shuf -i 1-5 -n 2 | wc -l"), "2")

    def test_filter_alone_waits(self):
        sh = Shell()
        self.assertTrue(sh("tac").endswith(sys_tools.HANG_SENTINEL))

    def test_expr(self):
        sh = Shell()
        self.assertEqual(sh("expr 5 + 3"), "8")
        self.assertEqual(sh("expr 3 \\* 4"), "12")
        self.assertEqual(sh("expr length hello"), "5")
        self.assertEqual(sh("expr 1 - 1"), "0")
        self.assertEqual(sh.status, 1)
        self.assertEqual(sh("expr 10 / 0"), "expr: division by zero")
        self.assertEqual(sh.status, 2)

    def test_dumps_and_sums(self):
        sh = Shell()
        self.assertEqual(sh("xxd /etc/hostname").splitlines()[0],
                         "00000000: 6970 2d31 3732 2d33 312d 3337 2d32 3034  ip-172-31-37-204")
        self.assertEqual(sh("hexdump -C /etc/hostname").splitlines()[-1], "00000011")
        self.assertEqual(sh("od -c /etc/hostname").splitlines()[1], "0000020  \\n")
        self.assertEqual(sh("echo hi | od -An -tx1"), " 68 69 0a")
        self.assertEqual(sh("xxd -r -p <<< '68656c6c6f'"), "hello")
        self.assertEqual(sh("strings /etc/hostname"), "ip-172-31-37-204")
        self.assertEqual(sh("cksum /etc/hostname"), "783802949 17 /etc/hostname")

    def test_diff_cmp(self):
        sh = Shell()
        sh("echo a > /tmp/a; echo b > /tmp/b")
        self.assertEqual(sh("diff /tmp/a /tmp/b"), "1c1\n< a\n---\n> b")
        self.assertEqual(sh.status, 1)
        self.assertEqual(sh("cmp /tmp/a /tmp/b"), "/tmp/a /tmp/b differ: byte 1, line 1")
        self.assertEqual(sh("diff /tmp/a /tmp/a"), "")
        self.assertEqual(sh.status, 0)


class Persona(unittest.TestCase):
    def test_terminal_and_locale(self):
        sh = Shell()
        self.assertEqual(sh("tty"), "/dev/pts/0")
        self.assertEqual(sh("echo x | tty"), "not a tty")
        self.assertEqual(sh("logname"), "ubuntu")
        self.assertEqual(sh("getconf LONG_BIT"), "64")
        self.assertEqual(sh("getconf _NPROCESSORS_ONLN"), sh("nproc"))
        self.assertEqual(sh("locale").splitlines()[0], "LANG=C.UTF-8")
        self.assertEqual(sh("echo $LANG"), "C.UTF-8")   # agrees with env (PERSONA_ISSUES 10.6)
        self.assertIn("LANG=C.UTF-8", sh("env"))

    def test_processes(self):
        sh = Shell()
        self.assertEqual(sh("pwdx 539"), "539: /home/ubuntu")
        self.assertEqual(sh("pwdx 1"), "1: Permission denied")
        self.assertEqual(sh("renice -n 5 -p 539"), "539 (process ID) old priority 0, new priority 5")
        self.assertIn("Operation not permitted", sh("renice -n 5 -p 1"))
        self.assertIn("539c", sh("fuser /home/ubuntu"))
        self.assertIn("/usr/bin/bash", sh("lsof -p 539"))
        self.assertIn("(readlink: Permission denied)", sh("lsof -p 1"))
        self.assertTrue(sh("lsof -i | head -1").startswith("COMMAND"))
        vm = sh("vmstat").splitlines()
        self.assertEqual(vm[2].split()[3], sh("free").splitlines()[1].split()[3])  # free kB agrees

    def test_whereis_and_absent(self):
        sh = Shell()
        self.assertEqual(sh("whereis ls"), "ls: /usr/bin/ls /usr/share/man/man1/ls.1.gz")
        self.assertIn("command not found", sh("cal"))
        self.assertIn("/usr/bin/getconf", sh("which getconf"))


class Files(unittest.TestCase):
    def test_du(self):
        sh = Shell()
        self.assertTrue(sh("du -sh").endswith("\t."))
        self.assertEqual(sh("du -sh /root"),
                         "du: cannot read directory '/root': Permission denied\n4.0K\t/root")
        self.assertIn("invalid option -- 'y'", sh("du -y"))

    def test_truncate_install_chgrp_mktemp(self):
        sh = Shell()
        self.assertEqual(sh("truncate -s 0 /var/log/wtmp"),
                         "truncate: cannot open '/var/log/wtmp' for writing: Permission denied")
        sh("echo data > /tmp/f; truncate -s 0 /tmp/f")
        self.assertEqual(sh("cat /tmp/f"), "")
        sh("install -m 755 /etc/hostname /tmp/x")
        self.assertTrue(sh("ls -l /tmp/x").startswith("-rwxr-xr-x"))
        sh("chgrp adm /tmp/x")
        self.assertIn("ubuntu adm", sh("ls -l /tmp/x"))
        self.assertIn("Operation not permitted", sh("chgrp root /tmp/x"))
        path = sh("mktemp")
        self.assertRegex(path, r"^/tmp/tmp\.[A-Za-z0-9]{10}$")
        self.assertTrue(sh(f"ls -l {path}").startswith("-rw-------"))

    def test_split(self):
        sh = Shell()
        sh("split -l 10 /etc/passwd /tmp/p_")
        self.assertIn("p_aa", sh("ls /tmp"))


class Waiting(unittest.TestCase):
    def test_sleep_waits_and_chain_continues(self):
        sh = Shell()
        self.assertEqual(sh("sleep 2; echo after"), "after")
        self.assertEqual(sh.wait, 2.0)
        sh("sleep 5 &")
        self.assertEqual(sh.wait, 0.0)          # a background sleep does not block
        self.assertTrue(sh("sleep infinity").endswith(sys_tools.HANG_SENTINEL))

    def test_timeout(self):
        sh = Shell()
        self.assertEqual(sh("timeout 1 sleep 5; echo $?"), "124")
        self.assertEqual(sh.wait, 1.0)
        self.assertEqual(sh("timeout 5 id -un"), "ubuntu")
        out = sh("timeout 3 nc -lvnp 4444; echo $?")    # a listener is cut off after 3 s
        self.assertTrue(out.endswith("124"))
        self.assertNotIn(sys_tools.HANG_SENTINEL, out)
        self.assertEqual(sh.wait, 3.0)

    def test_pagers_and_watch(self):
        sh = Shell()
        self.assertEqual(sh("more /etc/hostname"), "ip-172-31-37-204")
        out = sh("less /etc/hostname")
        self.assertTrue(out.endswith("(END)" + sys_tools.HANG_SENTINEL))
        self.assertEqual(sh("cat /etc/hostname | less | cat"), "ip-172-31-37-204")
        self.assertIn("Every 2.0s: uptime", sh("watch uptime"))
        self.assertTrue(sh("yes").endswith(sys_tools.HANG_SENTINEL))


if __name__ == "__main__":
    unittest.main()
