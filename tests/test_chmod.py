"""chmod stores modes in the VFS; ls -l shows them; ./file follows the x bit."""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import state_manager as sm  # noqa: E402
from vfs import apply_chmod_spec, mode_to_str, str_to_mode  # noqa: E402


def mode(spec, start=0o644, is_dir=False):
    return apply_chmod_spec(spec, start, is_dir)


class ModeParsing(unittest.TestCase):
    def test_octal(self):
        self.assertEqual(mode("755"), 0o755)
        self.assertEqual(mode("4750"), 0o4750)
        self.assertIsNone(mode("12345"))

    def test_symbolic(self):
        self.assertEqual(mode("+x"), 0o755)
        self.assertEqual(mode("u+x"), 0o744)
        self.assertEqual(mode("go-r"), 0o600)
        self.assertEqual(mode("u=rwx,go=rx"), 0o755)
        self.assertEqual(mode("a=r"), 0o444)
        self.assertEqual(mode("g=u", 0o700), 0o770)
        self.assertEqual(mode("+t", 0o777, True), 0o1777)
        self.assertEqual(mode("u+s", 0o755), 0o4755)

    def test_umask_applies_without_who(self):
        self.assertEqual(mode("+w", 0o444), 0o644)   # umask 022 keeps g/o write off
        self.assertEqual(mode("=x"), 0o111)

    def test_capital_x(self):
        self.assertEqual(mode("a+X", 0o644), 0o644)
        self.assertEqual(mode("a+X", 0o744), 0o755)
        self.assertEqual(mode("a+X", 0o644, True), 0o755)

    def test_invalid(self):
        for spec in ("zz", "u", "u+q", "8", ""):
            self.assertIsNone(mode(spec), spec)

    def test_string_round_trip(self):
        for m in (0o644, 0o755, 0o4750, 0o2755, 0o1777, 0o4644, 0o000):
            self.assertEqual(str_to_mode(mode_to_str(m, False)), m)
        self.assertEqual(mode_to_str(0o4750, False), "-rwsr-x---")
        self.assertEqual(mode_to_str(0o4644, False), "-rwSr--r--")
        self.assertEqual(mode_to_str(0o1777, True), "drwxrwxrwt")


class ChmodSession(unittest.TestCase):
    def setUp(self):
        sm._log_unknown_command = lambda *a, **k: None
        self.vfs = sm.create_session_vfs()

    def run_cmd(self, cmd, user="ubuntu"):
        return sm.get_response(cmd, username=user, client_ip="10.0.0.5", client_port=1, vfs=self.vfs)

    def perms(self, path):
        return self.run_cmd(f"ls -l {path}").split()[0]

    def test_chmod_changes_ls(self):
        self.run_cmd("touch bot.sh")
        self.assertEqual(self.perms("bot.sh"), "-rw-r--r--")
        self.assertEqual(self.run_cmd("chmod +x bot.sh"), "")
        self.assertEqual(self.perms("bot.sh"), "-rwxr-xr-x")
        self.assertIn("-rwxr-xr-x 1 ubuntu ubuntu", self.run_cmd("ls -l"))
        self.run_cmd("chmod -x bot.sh")
        self.assertEqual(self.perms("bot.sh"), "-rw-r--r--")

    def test_directories_and_recursive(self):
        self.run_cmd("mkdir d")
        self.run_cmd("touch d/a")
        self.run_cmd("chmod -R 700 d")
        self.assertIn("drwx------ 2 ubuntu ubuntu", self.run_cmd("ls -l"))
        self.assertTrue(self.run_cmd("ls -la d").splitlines()[1].startswith("drwx------"))
        self.assertEqual(self.perms("d/a"), "-rwx------")

    def test_execution_follows_x_bit(self):
        self.run_cmd("touch bot.sh")
        self.assertEqual(self.run_cmd("./bot.sh"), "bash: ./bot.sh: Permission denied")
        self.run_cmd("chmod 755 bot.sh")
        self.assertEqual(self.run_cmd("./bot.sh"), "")
        self.assertEqual(self.run_cmd("/home/ubuntu/bot.sh"), "")
        self.run_cmd("chmod 600 bot.sh")
        self.assertEqual(self.run_cmd("./bot.sh"), "bash: ./bot.sh: Permission denied")
        self.assertEqual(self.run_cmd("./nope"), "bash: ./nope: No such file or directory")
        self.assertEqual(self.run_cmd("/etc/passwd"), "bash: /etc/passwd: Permission denied")

    def test_variable_assignment_is_not_a_path(self):
        self.assertEqual(self.run_cmd("HISTFILE=/dev/null"), "")

    def test_bin_dirs_are_executable(self):
        self.assertEqual(self.perms("/usr/bin/id"), "-rwxr-xr-x")

    def test_cp_and_mv_keep_mode(self):
        self.run_cmd("touch a")
        self.run_cmd("chmod 755 a")
        self.run_cmd("cp a b")
        self.assertEqual(self.perms("b"), "-rwxr-xr-x")
        self.run_cmd("mv a c")
        self.assertEqual(self.perms("c"), "-rwxr-xr-x")
        self.run_cmd("rm c")
        self.run_cmd("touch c")
        self.assertEqual(self.perms("c"), "-rw-r--r--")

    def test_errors(self):
        try_help = "Try 'chmod --help' for more information."
        self.assertEqual(self.run_cmd("chmod"), f"chmod: missing operand\n{try_help}")
        self.assertEqual(self.run_cmd("chmod 755"), f"chmod: missing operand after ‘755’\n{try_help}")
        self.run_cmd("touch f")
        self.assertEqual(self.run_cmd("chmod zz f"), f"chmod: invalid mode: ‘zz’\n{try_help}")
        self.assertEqual(self.run_cmd("chmod 755 nope"),
                         "chmod: cannot access 'nope': No such file or directory")
        self.assertEqual(self.run_cmd("chmod 777 /etc/passwd"),
                         "chmod: changing permissions of '/etc/passwd': Operation not permitted")
        self.assertEqual(self.run_cmd("chmod -f 777 /etc/passwd"), "")
        self.assertEqual(self.perms("/etc/passwd"), "-rw-r--r--")

    def test_root_may_chmod_anything(self):
        self.assertEqual(self.run_cmd("chmod 600 /etc/passwd", user="root"), "")
        self.assertEqual(self.perms("/etc/passwd"), "-rw-------")

    def test_verbose(self):
        self.run_cmd("touch f")
        self.assertEqual(self.run_cmd("chmod -v 755 f"),
                         "mode of 'f' changed from 0644 (rw-r--r--) to 0755 (rwxr-xr-x)")
        self.assertEqual(self.run_cmd("chmod -v 755 f"), "mode of 'f' retained as 0755 (rwxr-xr-x)")
        self.assertEqual(self.run_cmd("chmod -c 755 f"), "")


if __name__ == "__main__":
    unittest.main()
