"""Phase 4 lab playbooks: every command gets a deterministic answer and no
playbook names a real host. Runs without paramiko (state_manager only)."""

import ipaddress
import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import state_manager as sm  # noqa: E402
from lab_playbooks import PLAYBOOKS  # noqa: E402

# Commands that reach the generic fallback on purpose: root-only tools get a
# fixed permission error, and the HISTFILE lines print nothing, as in bash.
EXPECTED_FALLBACK = {"ufw disable", "iptables -F", "unset HISTFILE", "export HISTFILE=/dev/null"}

_DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
# Persona-internal addresses (VPC, metadata service) are fine: they are part of the simulation.
_PERSONA_NETS = [ipaddress.ip_network(n) for n in ("172.31.0.0/16", "169.254.169.254/32")]


class LabPlaybooks(unittest.TestCase):
    def setUp(self):
        sm._log_unknown_command = lambda *a, **k: None
        sm._log_net_request = lambda *a, **k: None

    def test_no_unexpected_fallback(self):
        hits = []
        orig = sm._deterministic_fallback

        def spy(cmd, *a, **k):
            hits.append(cmd)
            return orig(cmd, *a, **k)

        sm._deterministic_fallback = spy
        try:
            for name, pb in PLAYBOOKS.items():
                vfs = sm.create_session_vfs()
                for cmd in pb["commands"]:
                    if cmd in ("exit", "logout"):
                        continue
                    out = sm.get_response(cmd, username="ubuntu", client_ip="192.168.56.1",
                                          client_port=50000, vfs=vfs)
                    self.assertIsInstance(out, str, f"{name}: {cmd}")
        finally:
            sm._deterministic_fallback = orig
        self.assertEqual(set(hits) - EXPECTED_FALLBACK, set())

    def test_every_playbook_logs_in_and_exits(self):
        for name, pb in PLAYBOOKS.items():
            self.assertTrue(any(u != "root" for u, _ in pb["credentials"]),
                            f"{name}: root is always rejected, needs another user")
            self.assertEqual(pb["commands"][-1], "exit", name)
            self.assertTrue(pb["password"])

    def test_only_documentation_addresses_and_domains(self):
        for name, pb in PLAYBOOKS.items():
            for cmd in pb["commands"]:
                for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", cmd):
                    addr = ipaddress.ip_address(ip)
                    self.assertTrue(any(addr in n for n in _DOC_NETS + _PERSONA_NETS),
                                    f"{name}: {ip} is not a documentation/persona address")
                for host in re.findall(r"https?://([^/:\s]+)", cmd):
                    if re.fullmatch(r"[\d.]+", host):
                        continue
                    self.assertTrue(host.endswith(".example"), f"{name}: {host} is not a .example domain")


if __name__ == "__main__":
    unittest.main()
