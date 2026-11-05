"""
The persona's wall clock: Africa/Cairo (EET +0200, EEST +0300 in summer),
the zone of the EC2 instance the outputs were captured on (Malak, 2026-11-04).

Everything the attacker sees (date, ps, systemctl, journal, ls -l times,
stat, the login banner) takes its local time from here, never from the
honeypot host's own clock (UTC on EC2).

Uses the system tz database when Python can read it (Ubuntu ships it);
otherwise Egypt's current rule from that database: summer time from the
last Friday of April 00:00 to the last Thursday of October 24:00 (in force
since 2023).
"""

from datetime import datetime, timedelta, timezone, tzinfo

NAME = "Africa/Cairo"
_STD, _DST = timedelta(hours=2), timedelta(hours=3)


def _last_weekday(year: int, month: int, weekday: int) -> datetime:
    """Last given weekday (Mon=0) of a month, at 00:00."""
    nxt = datetime(year + (month == 12), month % 12 + 1, 1)
    d = nxt - timedelta(days=1)
    return d - timedelta(days=(d.weekday() - weekday) % 7)


class _EgyptRule(tzinfo):
    """Africa/Cairo for 2023 onwards, without the tz database."""

    @staticmethod
    def _bounds(year: int):
        """Summer time in local wall time: [start, end); end is Thu 24:00 EEST."""
        start = _last_weekday(year, 4, 4)                         # last Fri of April 00:00
        end = _last_weekday(year, 10, 3) + timedelta(hours=24)    # last Thu of October 24:00
        return start, end

    def _dst_now(self, local: datetime) -> bool:
        if local.year < 2023:
            return False
        start, end = self._bounds(local.year)
        wall = local.replace(tzinfo=None)
        if end - timedelta(hours=1) <= wall < end:
            return local.fold == 0      # the repeated hour: first pass is still EEST
        return start <= wall < end

    def utcoffset(self, dt):
        return _DST if self._dst_now(dt) else _STD

    def dst(self, dt):
        return _DST - _STD if self._dst_now(dt) else timedelta(0)

    def tzname(self, dt):
        return "EEST" if self._dst_now(dt) else "EET"

    def fromutc(self, dt):
        utc = dt.replace(tzinfo=None)
        if utc.year >= 2023:
            start, end = self._bounds(utc.year)
            if start - _STD <= utc < end - _DST:
                return (utc + _DST).replace(tzinfo=self, fold=0)
            local = utc + _STD
            fold = 1 if end - timedelta(hours=1) <= local < end else 0
            return local.replace(tzinfo=self, fold=fold)
        return (utc + _STD).replace(tzinfo=self)


def _load():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(NAME)
    except Exception:  # no tz database on this host (e.g. Windows without tzdata)
        return _EgyptRule()


TZ = _load()


def now() -> datetime:
    """Current persona time (timezone-aware)."""
    return datetime.now(timezone.utc).astimezone(TZ)


def naive_now() -> datetime:
    """Current persona wall-clock time without tzinfo (for `ls -l` style stamps)."""
    return now().replace(tzinfo=None)


def offset(t: datetime, colon: bool = False) -> str:
    """+0200 / +0300 (or +02:00) for an aware datetime."""
    off = int(t.utcoffset().total_seconds() // 60)
    sign = "+" if off >= 0 else "-"
    h, m = divmod(abs(off), 60)
    return f"{sign}{h:02d}:{m:02d}" if colon else f"{sign}{h:02d}{m:02d}"


# coreutils ls: a time older than six months (half a Gregorian year) or in the
# future is shown with its year instead of hour:minute.
_SIX_MONTHS = timedelta(seconds=31556952 // 2)


def ls_date(stamp: str) -> str:
    """Display form of a VFS date. The VFS stores `Mon dd HH:MM` (no year) or
    `Mon dd  YYYY`; a yearless date is taken as this year, or last year when
    that would put it more than a day in the future (same rule as find/stat)."""
    s = " ".join(stamp.split())
    try:
        t = datetime.strptime(s, "%b %d %H:%M")
    except ValueError:
        return stamp  # already has a year, or not a date we know
    now = naive_now()
    t = t.replace(year=now.year)
    if t > now + timedelta(days=1):
        t = t.replace(year=now.year - 1)
    if now - _SIX_MONTHS < t <= now + timedelta(minutes=1):
        return stamp
    return f"{t:%b} {t.day:2d}  {t.year}"
