"""SSH layer: log escaping, no-tty behaviour, and the non-blocking event feed."""

import importlib
import os
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import events  # noqa: E402

try:
    import paramiko  # noqa: F401
    HAVE_SERVER = os.path.exists(os.path.join(ROOT, "Honeypot", "server.key"))
except ImportError:
    HAVE_SERVER = False


@unittest.skipUnless(HAVE_SERVER, "needs paramiko and Honeypot/server.key")
class SshServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ss = importlib.import_module("ssh_server")

    def test_hostile_text_cannot_forge_log_lines(self):
        safe = self.ss._safe("evil\n2026-01-01 | 1.2.3.4 | admin:x | ACCEPTED\x1b[2J")
        self.assertNotIn("\n", safe)
        self.assertNotIn("|", safe)
        self.assertNotIn("\x1b", safe)

    def test_banner_and_algorithms_look_like_openssh_8_9(self):
        self.assertTrue(self.ss.SSH_BANNER.startswith("SSH-2.0-OpenSSH_8.9p1 Ubuntu-"))
        self.assertNotIn("mlkem768x25519-sha256", self.ss.SSH_KEX)  # OpenSSH 9.9+ only
        self.assertFalse(any(c.endswith("-cbc") for c in self.ss.SSH_CIPHERS))

    def test_password_prompts_without_a_terminal(self):
        import state_manager as sm
        vfs = sm.create_session_vfs()
        su = sm.get_response("su", username="ubuntu", vfs=vfs)
        self.assertEqual(self.ss._no_tty_password_failure("su", su), "su: must be run from a terminal")
        start = sm.get_response("systemctl start ssh", username="ubuntu", vfs=vfs)
        self.assertEqual(
            self.ss._no_tty_password_failure("systemctl start ssh", start),
            "Failed to open /dev/tty: No such device or address\n"
            "Failed to open /dev/tty: No such device or address\n"
            "Failed to start ssh.service: Interactive authentication required.\n"
            "See system logs and 'systemctl status ssh.service' for details.",
        )


class Events(unittest.TestCase):
    def test_disabled_without_url(self):
        events.EVENT_URL = ""
        before = events.stats()["queued"]
        events.emit("command", command="ls")
        self.assertLessEqual(events.stats()["queued"], before)

    def test_dead_backend_never_blocks(self):
        events.EVENT_URL = "http://127.0.0.1:9/unreachable"
        t0 = time.time()
        for i in range(events.MAX_QUEUE + 50):
            events.emit("command", seq=i)
        self.assertLess(time.time() - t0, 2.0)
        events.EVENT_URL = ""

    def test_attacker_output_is_capped(self):
        big = "A" * (events.MAX_FIELD * 10)
        self.assertLess(len(events._cap(big)), events.MAX_FIELD + 100)


if __name__ == "__main__":
    unittest.main()
