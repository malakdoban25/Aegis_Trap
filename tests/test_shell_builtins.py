"""Bash builtins, background jobs (`&`) and arithmetic (Honeypot/shell_builtins.py, arith.py)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Honeypot"))

import state_manager as sm  # noqa: E402
import arith  # noqa: E402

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


class NoBuiltinIsMissing(unittest.TestCase):
    def test_every_builtin_is_known(self):
        sh = Shell()
        for b in sorted(sm.shell_builtins.BUILTINS):
            if b == "exit":
                continue  # the bare word is ssh_server's
            out = sh(b)
            self.assertNotIn("command not found", out, b)


class BackgroundJobs(unittest.TestCase):
    def test_job_line_and_done_notice(self):
        sh = Shell()
        first = sh("echo hi &")
        self.assertRegex(first, r"^\[1\] \d+\nhi$")
        self.assertEqual(sh("pwd"), "/home/ubuntu\n[1]+  Done                    echo hi")
        self.assertEqual(sh("jobs"), "")

    def test_running_jobs_and_kill(self):
        sh = Shell()
        sh("sleep 1000 &")
        self.assertEqual(sh("jobs"), "[1]+  Running                 sleep 1000 &")
        self.assertEqual(sh("kill %1"), "[1]+  Terminated              sleep 1000")
        self.assertEqual(sh("kill %1"), "-bash: kill: %1: no such job")

    def test_exit_status_of_failed_job(self):
        sh = Shell()
        sh("nosuchtool &")
        self.assertIn("Exit 127                nosuchtool", sh("true"))

    def test_nohup_miner_line(self):
        sh = Shell()
        sh("touch kworker; chmod +x kworker")
        self.assertRegex(sh("nohup ./kworker >/dev/null 2>&1 &"), r"^\[1\] \d+$")
        self.assertEqual(sh("jobs"), "[1]+  Running                 nohup ./kworker >/dev/null 2>&1 &")
        self.assertNotIn("nohup.out", sh("ls"))

    def test_nohup_missing_program(self):
        sh = Shell()
        self.assertEqual(sh("nohup ./missing"),
                         "nohup: ignoring input and appending output to 'nohup.out'\n"
                         "nohup: failed to run command './missing': No such file or directory")
        self.assertEqual(sh.status, 127)

    def test_redirections_are_not_jobs(self):
        sh = Shell()
        self.assertEqual(sh("echo a 2>&1"), "a")
        self.assertEqual(sh("echo a &>/dev/null"), "")

    def test_job_control_without_jobs(self):
        sh = Shell()
        self.assertEqual(sh("fg"), "-bash: fg: current: no such job")
        self.assertEqual(sh("bg"), "-bash: bg: current: no such job")
        self.assertEqual(sh("disown"), "-bash: disown: current: no such job")
        self.assertEqual(sh("wait"), "")


class Builtins(unittest.TestCase):
    def test_printf(self):
        sh = Shell()
        self.assertEqual(sh("printf '%s=%d\\n' a 1 b 2"), "a=1\nb=2")
        self.assertEqual(sh("printf '%05.1f|%-4s|%x\\n' 3.14159 ab 255"), "003.1|ab  |ff")
        self.assertEqual(sh("printf '%d\\n' abc"), "-bash: printf: abc: invalid number\n0")
        self.assertEqual(sh("printf"), "printf: usage: printf [-v var] format [arguments]")
        self.assertEqual(sh.status, 2)
        self.assertEqual(sh("printf '%b' 'a\\tb'"), "a\tb")

    def test_alias(self):
        sh = Shell()
        self.assertIn("alias ll='ls -alF'", sh("alias"))
        self.assertTrue(sh("ll").startswith("total"))
        sh("alias x='echo aliased'")
        self.assertEqual(sh("x hi"), "aliased hi")
        self.assertEqual(sh("type x"), "x is aliased to `echo aliased'")
        sh("unalias x")
        self.assertEqual(sh("unalias x"), "-bash: unalias: x: not found")

    def test_source(self):
        sh = Shell()
        self.assertEqual(sh("source ~/.bashrc"), "")
        self.assertEqual(sh(". /etc/shadow"), "-bash: /etc/shadow: Permission denied")
        self.assertEqual(sh("source /nope"), "-bash: /nope: No such file or directory")

    def test_umask(self):
        sh = Shell()
        self.assertEqual(sh("umask"), "0022")
        self.assertEqual(sh("umask -S"), "u=rwx,g=rx,o=rx")
        sh("umask 077")
        self.assertEqual(sh("umask"), "0077")

    def test_trap(self):
        sh = Shell()
        self.assertEqual(sh("trap"), "")
        sh("trap 'echo bye' EXIT INT")
        self.assertEqual(sh("trap -p"), "trap -- 'echo bye' EXIT\ntrap -- 'echo bye' SIGINT")
        self.assertEqual(sh("trap x FOO"), "-bash: trap: FOO: invalid signal specification")

    def test_exit_in_a_list_ends_the_session(self):
        sh = Shell()
        out = sh("id; exit")
        self.assertTrue(out.endswith("logout" + sm.EXIT_SENTINEL))

    def test_dir_stack(self):
        sh = Shell()
        self.assertEqual(sh("pushd /tmp"), "/tmp ~")
        self.assertEqual(sh("popd"), "~")
        self.assertEqual(sh("popd"), "-bash: popd: directory stack empty")


class TestBuiltin(unittest.TestCase):
    def test_file_tests(self):
        sh = Shell()
        self.assertEqual(sh("[ -f /etc/passwd ] && echo yes"), "yes")
        self.assertEqual(sh("[ -d /etc/passwd ] || echo no"), "no")
        self.assertEqual(sh("[ -r /etc/shadow ] || echo no"), "no")
        self.assertEqual(sh("[ -e /etc/shadow ] && echo yes"), "yes")
        self.assertEqual(sh("[ ! -e /nope ] && echo yes"), "yes")

    def test_double_bracket_keeps_its_operators(self):
        sh = Shell()
        self.assertEqual(sh("[[ -f /etc/passwd && -d /tmp ]] && echo both"), "both")
        self.assertEqual(sh("[[ abc == a* ]] && echo glob"), "glob")

    def test_errors(self):
        sh = Shell()
        self.assertEqual(sh("test 1 -eq a"), "-bash: test: a: integer expression expected")
        self.assertEqual(sh("[ a b ]"), "-bash: [: b: binary operator expected")
        self.assertEqual(sh("[ 1 -lt 2"), "-bash: [: missing `]'")
        self.assertEqual(sh.status, 2)


class Arithmetic(unittest.TestCase):
    def test_expansion(self):
        sh = Shell()
        self.assertEqual(sh("echo $((3*4+1)) $((2**10)) $((-7/2)) $((0x10))"), "13 1024 -3 16")
        self.assertEqual(sh("x=5; echo $((x+1))"), "6")
        self.assertEqual(sh("echo $((7/0))"), '-bash: 7/0: division by 0 (error token is "0")')

    def test_command_and_let(self):
        sh = Shell()
        self.assertEqual(sh("(( 2 > 1 )) && echo yes"), "yes")
        self.assertEqual(sh("let y=3+4; echo $y"), "7")
        sh("(( 0 ))")
        self.assertEqual(sh.status, 1)

    def test_no_eval_and_bounded(self):
        with self.assertRaises(arith.ArithError):
            arith.evaluate("__import__('os')", {})
        self.assertEqual(arith.evaluate("2**64", {}), 0)        # 64-bit wrap
        with self.assertRaises(arith.ArithError):
            arith.evaluate("1+" * 600, {})


if __name__ == "__main__":
    unittest.main()
