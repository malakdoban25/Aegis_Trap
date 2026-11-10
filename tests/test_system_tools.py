"""Persona and system commands (Honeypot/system_tools.py, Batch D) and the chronyd persona."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Honeypot"))

import state_manager as sm  # noqa: E402
import system_tools  # noqa: E402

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


class Identity(unittest.TestCase):
    def test_machine_id_is_one_value(self):
        sh = Shell()
        mid = sh("cat /etc/machine-id")
        self.assertRegex(mid, r"^[0-9a-f]{32}$")
        self.assertEqual(sh("cat /var/lib/dbus/machine-id"), mid)
        self.assertTrue(sh("ls -l /var/lib/dbus/machine-id").startswith("lrwxrwxrwx"))
        self.assertIn(f"Machine ID: {mid}", sh("hostnamectl"))

    def test_hostnamectl_agrees_with_persona(self):
        sh = Shell()
        out = sh("hostnamectl")
        self.assertIn(f"Static hostname: {sh('hostname')}", out)
        self.assertIn(f"Kernel: Linux {sh('uname -r')}", out)
        self.assertIn("Virtualization: amazon", out)
        boot = sh("journalctl --list-boots").split()[1]
        self.assertIn(f"Boot ID: {boot}", out)
        self.assertRegex(boot, r"^[0-9a-f]{32}$")
        self.assertIn("AUTHENTICATING FOR org.freedesktop.hostname1", sh("hostnamectl set-hostname x"))

    def test_locale_and_dns(self):
        sh = Shell()
        self.assertIn("System Locale: LANG=C.UTF-8", sh("localectl"))
        out = sh("resolvectl status")
        self.assertIn("DNS Servers: 172.31.0.2", out)
        self.assertIn("DNS Domain: eu-central-1.compute.internal", out)
        self.assertEqual(sh("systemd-resolve --status"), out)

    def test_cloud(self):
        sh = Shell()
        self.assertEqual(sh("cloud-init status"), "status: done")
        self.assertEqual(sh("cloud-init query region"), "eu-central-1")
        self.assertEqual(sh("ec2metadata --instance-id"), "i-0a1b2c3d4e5f67890")


class TimeDaemon(unittest.TestCase):
    def test_chronyd_everywhere(self):
        sh = Shell()
        self.assertNotIn("timesyncd", sh("ps aux"))
        self.assertIn("_chrony      234", sh("ps aux"))
        self.assertIn("_chrony      235     234", sh("ps -ef"))
        self.assertIn("chronyd---chronyd", sh("pstree"))
        self.assertEqual(sh("pgrep chronyd"), "234\n235")
        self.assertIn("chrony.service", sh("systemctl list-units --type=service"))
        self.assertIn("127.0.0.1:323", sh("ss -ulpn"))
        self.assertIn(" [ + ]  chrony", sh("service --status-all"))
        self.assertIn("_chrony:x:109:118:", sh("cat /etc/passwd"))
        self.assertIn("NTP service: n/a", sh("timedatectl"))

    def test_chronyc(self):
        sh = Shell()
        self.assertIn("Reference ID    : A9FEA97B (169.254.169.123)", sh("chronyc tracking"))
        self.assertIn("^* 169.254.169.123", sh("chronyc sources"))
        self.assertEqual(sh("chronyc makestep"), "501 Not authorised")


class Disks(unittest.TestCase):
    def test_swap_and_blocks(self):
        sh = Shell()
        self.assertEqual(sh("swapon --show"), "")
        self.assertTrue(sh("cat /proc/swaps").startswith("Filename"))
        self.assertEqual(sh("blkid"), "")
        self.assertEqual(sh.status, 2)
        self.assertIn("fdisk: cannot open /dev/nvme0n1: Permission denied", sh("fdisk -l"))
        self.assertIn('UUID="2c2574b7-de75-4c93-ba58-7a715ae01e23"', Shell("root")("blkid"))
        tree = sh("findmnt")
        self.assertTrue(tree.splitlines()[1].startswith("/ "))
        self.assertIn("└─/boot/efi", tree)
        self.assertIn("/dev/nvme0n1p1", sh("findmnt /"))


class Misc(unittest.TestCase):
    def test_ldd(self):
        sh = Shell()
        out = sh("ldd /bin/ls")
        self.assertIn("libselinux.so.1 => /lib/x86_64-linux-gnu/libselinux.so.1", out)
        self.assertEqual(sh("ldd /etc/passwd"), "\tnot a dynamic executable")
        self.assertNotIn("command not found", sh("ldd /usr/bin/curl"))

    def test_sysstat_and_alternatives(self):
        sh = Shell()
        self.assertIn("(ip-172-31-37-204)", sh("iostat"))
        self.assertIn("all    0.00", sh("mpstat"))
        self.assertEqual(sh("update-alternatives --list vi"), "/usr/bin/vim.basic\n/usr/bin/vim.tiny")
        self.assertIn("no alternatives for foo", sh("update-alternatives --list foo"))
        self.assertIn("timers listed.", sh("systemctl list-timers"))

    def test_last_reboot(self):
        sh = Shell()
        out = sh("last reboot").splitlines()
        self.assertTrue(out[0].startswith("reboot   system boot  6.8.0-1046-aws"))
        self.assertTrue(out[-1].startswith("wtmp begins"))

    def test_sudo_n_and_imds(self):
        sh = Shell()
        self.assertEqual(sh("sudo -n true"), "sudo: a password is required")
        self.assertEqual(sh.status, 1)
        self.assertTrue(sm.sudo_non_interactive("sudo -n id"))
        self.assertFalse(sm.sudo_non_interactive("sudo id -n"))
        self.assertIn("401 - Unauthorized", sh("curl -s http://169.254.169.254/latest/meta-data/instance-id"))
        self.assertEqual(sh("curl -sf http://169.254.169.254/latest/meta-data/instance-id; echo $?"), "22")
        tok = 'TOKEN=$(curl -s -X PUT http://169.254.169.254/latest/api/token ' \
              '-H "X-aws-ec2-metadata-token-ttl-seconds: 21600"); '
        self.assertEqual(sh(tok + 'curl -s -H "X-aws-ec2-metadata-token: $TOKEN" '
                                  'http://169.254.169.254/latest/meta-data/instance-id'),
                         "i-0a1b2c3d4e5f67890")


if __name__ == "__main__":
    unittest.main()
