"""Compound commands (Honeypot/compound.py) and ${...} parameter expansion."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Honeypot"))

import state_manager as sm  # noqa: E402
import compound  # noqa: E402

sm._log_unknown_command = lambda *a, **k: None
sm._log_net_request = lambda *a, **k: None
HANG = "\x00__HANG__\x00"


class Shell:
    def __init__(self):
        self.vfs = sm.create_session_vfs()

    def __call__(self, line):
        return sm.get_response(line, username="ubuntu", client_ip="10.0.0.5",
                               client_port=50000, vfs=self.vfs)

    @property
    def status(self):
        return self.vfs.last_status


class Conditionals(unittest.TestCase):
    def test_if_elif_else(self):
        sh = Shell()
        self.assertEqual(sh("if [ -f /etc/passwd ]; then echo yes; else echo no; fi"), "yes")
        self.assertEqual(sh("if [ -d /nope ]; then echo a; elif [ -e /etc/shadow ]; then echo b; fi"), "b")
        self.assertEqual(sh("if ps aux | grep -q sshd; then echo running; fi"), "running")
        self.assertEqual(sh("if ! [ -e /nope ]; then echo absent; fi"), "absent")

    def test_case(self):
        sh = Shell()
        self.assertEqual(sh("case $(uname -m) in x86_64) echo amd;; *) echo other;; esac"), "amd")
        self.assertEqual(sh('a=foo.sh; case "$a" in *.py|*.sh) echo script ;; esac'), "script")

    def test_case_patterns_do_not_glob(self):
        sh = Shell()
        sh("touch zz")
        self.assertEqual(sh("case q in *) echo default;; esac"), "default")


class Loops(unittest.TestCase):
    def test_while_until_for(self):
        sh = Shell()
        self.assertEqual(sh("x=0; while [ $x -lt 3 ]; do echo $x; x=$((x+1)); done"), "0\n1\n2")
        self.assertEqual(sh("until false; do break; done; echo out"), "out")
        self.assertEqual(sh("for i in 1 2 3 4; do [ $i -eq 3 ] && continue; echo $i; done"), "1\n2\n4")
        self.assertEqual(sh("for ((i=0;i<3;i++)); do echo n$i; done"), "n0\nn1\nn2")
        self.assertEqual(sh("for f in /etc/host*; do echo $f; done"), "/etc/hostname\n/etc/hosts")
        self.assertEqual(sh("for i in a b c; do echo $i; done | tail -1"), "c")

    def test_while_read(self):
        sh = Shell()
        self.assertEqual(sh("cat /etc/passwd | while read l; do echo ${l%%:*}; done | head -2"),
                         "root\ndaemon")
        self.assertEqual(sh("while IFS=: read u x rest; do echo $u; done < /etc/passwd | head -1"),
                         "root")

    def test_endless_loop_keeps_the_terminal_busy(self):
        sh = Shell()
        out = sh("while true; do echo spin; done")
        self.assertTrue(out.endswith(HANG))
        self.assertEqual(out.count("spin"), compound.MAX_ITER)

    def test_background_loop_shows_one_pass(self):
        sh = Shell()
        out = sh("while true; do echo tick; done &")
        self.assertRegex(out, r"^\[1\] \d+\ntick$")
        self.assertIn("Running", sh("jobs"))


class Functions(unittest.TestCase):
    def test_define_call_return(self):
        sh = Shell()
        self.assertEqual(sh("f() { echo hello $1; return 3; }; f world; echo rc=$?"), "hello world\nrc=3")
        self.assertEqual(sh("f bob"), "hello bob")
        self.assertEqual(sh("function g { local v=in; echo $v; }; g; echo [$v]"), "in\n[]")

    def test_awk_dollars_inside_function(self):
        sh = Shell()
        self.assertEqual(sh("t() { echo 1 2 | awk '{print $2}'; }; t x y"), "2")

    def test_fork_bomb_stalls(self):
        sh = Shell()
        self.assertTrue(sh(":(){ :|:& };:").endswith(HANG))


class Syntax(unittest.TestCase):
    def test_errors(self):
        sh = Shell()
        self.assertEqual(sh("if then fi"), "-bash: syntax error near unexpected token `then'")
        self.assertEqual(sh("fi"), "-bash: syntax error near unexpected token `fi'")
        self.assertEqual(sh("{ }"), "-bash: syntax error near unexpected token `}'")
        self.assertEqual(sh("if true; then echo x"), "-bash: syntax error: unexpected end of file")
        self.assertEqual(sh.status, 2)

    def test_continuation(self):
        need = compound.needs_more_input
        self.assertEqual(need("if true; then"), "\n")
        self.assertEqual(need('echo "abc'), "\n")
        self.assertEqual(need("ls |"), "\n")
        self.assertEqual(need("true &&"), "\n")
        self.assertEqual(need("echo a \\"), "")
        self.assertIsNone(need("if true; then echo x; fi"))
        self.assertIsNone(need("echo done"))
        self.assertIsNone(need("fi"))


class ParameterExpansion(unittest.TestCase):
    def test_operators(self):
        sh = Shell()
        self.assertEqual(sh("x=hello.tar.gz; echo ${x%.gz} ${x##*.} ${#x} ${x/hello/bye} ${x:0:5} ${x^^}"),
                         "hello.tar gz 12 bye.tar.gz hello HELLO.TAR.GZ")
        self.assertEqual(sh("echo ${y:-def} ${z:=set}; echo $z"), "def set\nset")

    def test_quotes_and_unset(self):
        sh = Shell()
        self.assertEqual(sh("echo \"it's $HOME\" '$HOME' $NOPE."), "it's /home/ubuntu $HOME .")
        self.assertEqual(sh("echo $HISTFILE"), "/home/ubuntu/.bash_history")


if __name__ == "__main__":
    unittest.main()
