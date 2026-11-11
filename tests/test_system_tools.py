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


class SystemDaemons(unittest.TestCase):
    """dbus, snapd, logind, ssm-agent (+ worker) in every process view (PERSONA_ISSUES 15)."""
    DAEMONS = [  # (pid, ppid, ps aux user, comm, pstree node)
        ("453", "1", "message+", "dbus-daemon", "|-dbus-daemon\n"),
        ("457", "1", "root", "snapd", "|-snapd---"),
        ("460", "1", "root", "systemd-logind", "|-systemd-logind\n"),
        ("1151", "1", "root", "amazon-ssm-agen", "|-amazon-ssm-agen-+-ssm-agent-worke"),
        ("1166", "1151", "root", "ssm-agent-worke", "-+-ssm-agent-worke---"),
    ]

    def test_ps_aux_ef_pstree(self):
        sh = Shell()
        aux = {ln.split()[1]: ln for ln in sh("ps aux").splitlines()[1:]}
        ef = {ln.split()[1]: ln.split() for ln in sh("ps -ef").splitlines()[1:]}
        tree = sh("pstree")
        for pid, ppid, user, comm, node in self.DAEMONS:
            self.assertTrue(aux[pid].startswith(user), pid)
            self.assertEqual(ef[pid][2], ppid, pid)
            self.assertIn(node, tree, pid)
            self.assertIn(f"{pid} {comm}", sh(f"pgrep -l {comm}"), pid)
        self.assertIn("@dbus-daemon --system", aux["453"])
        self.assertIn("/snap/amazon-ssm-agent/12322/amazon-ssm-agent", aux["1151"])
        # ps sorts by PID: the ps row (612) comes before the ssm-agent rows
        pids = [int(p) for p in aux]
        self.assertEqual(pids, sorted(pids))
        self.assertEqual(len(aux), len(sm._PROCS) + 1)   # + ps itself

    def test_pstree_flags(self):
        sh = Shell()
        out = sh("pstree -pu")
        self.assertIn("|-dbus-daemon(453,messagebus)", out)
        self.assertIn("|-amazon-ssm-agen(1151)-+-ssm-agent-worke(1166)", out)
        self.assertIn("|-chronyd(234,_chrony)---chronyd(235)", out)
        self.assertIn("|-rsyslogd(384,syslog)---3*[{rsyslogd}]", out)
        self.assertIn("sshd(538,ubuntu)---bash(539)---pstree(640)", out)
        self.assertIn("sshd(538)---bash(539)", Shell("root")("pstree -pu"))  # no user change

    def test_systemctl_and_service(self):
        sh = Shell()
        units = sh("systemctl list-units")
        for unit in ("dbus.service", "snapd.service", "systemd-logind.service",
                     "snap.amazon-ssm-agent.amazon-ssm-agent.service"):
            self.assertIn(unit, units)
        self.assertIn("Main PID: 453 (dbus-daemon)", sh("systemctl status dbus"))
        self.assertIn("Main PID: 460 (systemd-logind)", sh("systemctl status systemd-logind"))
        ssm = sh("systemctl status snap.amazon-ssm-agent.amazon-ssm-agent")
        self.assertIn("Main PID: 1151 (amazon-ssm-agen)", ssm)
        self.assertIn("`-1166 /snap/amazon-ssm-agent/12322/ssm-agent-worker", ssm)
        self.assertIn("|-234 /usr/sbin/chronyd -F 1\n             `-235", sh("systemctl status chrony"))
        self.assertIn("could not be found", sh("systemctl status amazon-ssm-agent"))
        self.assertIn(" [ + ]  dbus", sh("service --status-all"))
        self.assertNotIn("[ - ]  dbus", sh("service --status-all"))

    def test_killall_and_uids(self):
        sh = Shell()
        self.assertEqual(sh("killall snapd"), "snapd(457): Operation not permitted")
        self.assertEqual(sh("killall dbus-daemon"), "dbus-daemon(453): Operation not permitted")
        self.assertEqual(sh("killall systemd-logind"), "systemd-logind(460): Operation not permitted")
        # psmisc prints the full program name when comm is cut at 15 characters
        self.assertEqual(sh("killall -9 ssm-agent-worke"), "ssm-agent-worker(1166): Operation not permitted")
        self.assertEqual(sh("killall amazon-ssm-agent"), "amazon-ssm-agent(1151): Operation not permitted")
        self.assertIn("message+   102 dbus-daemon", sh("ps -eo user,uid,comm"))
        self.assertIn("_chrony    109 chronyd", sh("ps -eo user,uid,comm"))

    def test_logs_and_banner_agree(self):
        sh = Shell()
        self.assertIn("systemd-logind[460]: New session 2 of user ubuntu.", sh("journalctl"))
        self.assertEqual(sm.BANNER_PROCESSES, len(sm._PROCS))
        self.assertIn("Tasks:  22 total", sh("top -bn1"))


class Loginctl(unittest.TestCase):
    def test_sessions_and_users(self):
        sh = Shell()
        self.assertEqual(sh("loginctl"), "SESSION  UID USER   SEAT TTY\n      2 1000 ubuntu      pts/0\n\n"
                                         "1 sessions listed.")
        self.assertEqual(sh("loginctl list-sessions --no-legend"), "      2 1000 ubuntu      pts/0")
        self.assertEqual(sh("loginctl list-users"), " UID USER\n1000 ubuntu\n\n1 users listed.")

    def test_show_session(self):
        sh = Shell()
        out = sh("loginctl show-session 2")
        for prop in ("Id=2", "User=1000", "Name=ubuntu", "TTY=pts/0", "Remote=yes", "RemoteHost=10.0.0.5",
                     "Service=sshd", "Scope=session-2.scope", "Leader=501", "State=active"):
            self.assertIn(prop + "\n", out + "\n")
        self.assertEqual(sh("loginctl show-session 2 -p Name -p TTY"), "Name=ubuntu\nTTY=pts/0")
        self.assertEqual(sh("loginctl show-session 2 --property=Leader --value"), "501")
        self.assertEqual(sh("loginctl show-session 9"), "Failed to get session path: No session '9' known")
        self.assertEqual(sh.status, 1)
        # agrees with the shell's own session id
        self.assertEqual(sh("echo $XDG_SESSION_ID"), "2")

    def test_changes_need_polkit(self):
        sh = Shell()
        out = sh("loginctl terminate-session 2")
        self.assertIn("AUTHENTICATING FOR org.freedesktop.login1.manage", out)
        self.assertIn(sm.PASSWORD_SENTINEL, out)
        self.assertTrue(out.endswith("Could not terminate session: Access denied"))
        self.assertIn("org.freedesktop.login1.set-user-linger", sh("loginctl enable-linger ubuntu"))
        self.assertEqual(Shell("root")("loginctl kill-user ubuntu"), "")
        self.assertEqual(sh("loginctl frobnicate"), "Unknown command verb frobnicate.")

    def test_out_of_scope_stay_not_found(self):
        sh = Shell()
        self.assertIn("command not found", sh("networkctl"))
        self.assertIn("command not found", sh("snap list"))
        self.assertNotIn("command not found", sh("loginctl user-status"))   # unmodelled: empty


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
