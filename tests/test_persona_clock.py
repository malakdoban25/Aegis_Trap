"""The persona clock follows Africa/Cairo, including Egypt's summer time."""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "Honeypot"))

import persona_clock  # noqa: E402


def local(zone, utc_iso):
    return datetime.fromisoformat(utc_iso).replace(tzinfo=timezone.utc).astimezone(zone)


class EgyptRule(unittest.TestCase):
    """The built-in rule used when the host has no tz database."""

    zone = persona_clock._EgyptRule()

    def check(self, utc_iso, expected):
        t = local(self.zone, utc_iso)
        self.assertEqual(f"{t:%a %Y-%m-%d %H:%M} {t.tzname()} {persona_clock.offset(t)}", expected)
        self.assertEqual(t.astimezone(timezone.utc), datetime.fromisoformat(utc_iso).replace(tzinfo=timezone.utc))

    def test_winter_and_summer(self):
        self.check("2027-01-20T10:00:00", "Wed 2027-01-20 12:00 EET +0200")
        self.check("2026-07-01T10:00:00", "Wed 2026-07-01 13:00 EEST +0300")

    def test_spring_forward_last_friday_of_april(self):
        self.check("2026-04-23T21:59:00", "Thu 2026-04-23 23:59 EET +0200")
        self.check("2026-04-23T22:00:00", "Fri 2026-04-24 01:00 EEST +0300")

    def test_fall_back_last_thursday_of_october(self):
        self.check("2026-10-29T20:59:00", "Thu 2026-10-29 23:59 EEST +0300")
        self.check("2026-10-29T21:00:00", "Thu 2026-10-29 23:00 EET +0200")


class SameAsTzDatabase(unittest.TestCase):
    """Where the host has the tz database, the rule must agree with it."""

    def test_rule_matches_zoneinfo(self):
        try:
            from zoneinfo import ZoneInfo
            real = ZoneInfo("Africa/Cairo")
        except Exception:
            self.skipTest("no tz database on this host")
        rule = persona_clock._EgyptRule()
        for hours in range(0, 24 * 365 * 3, 7):
            utc = datetime(2024, 1, 1, tzinfo=timezone.utc) + timedelta(hours=hours)
            a, b = utc.astimezone(real), utc.astimezone(rule)
            self.assertEqual((a.replace(tzinfo=None), a.tzname()), (b.replace(tzinfo=None), b.tzname()), utc)


if __name__ == "__main__":
    unittest.main()
