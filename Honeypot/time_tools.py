"""
date and timedatectl on the persona clock (EET, UTC+2), coreutils 8.32 /
systemd 249 formats.

The exact `date` forms in state_manager's tables still answer first; this
handles every other argument combination. The formatter is our own so the
output does not depend on the host's C library (Windows has no %e or %-d).
"""

import re
from datetime import datetime, timedelta, timezone

from sys_tools import R, PERSONA_TZ, handler, usage_err

PASSWORD_SENTINEL = "\x00__PASSWORD__\x00"
TZ_NAME = "Africa/Cairo"  # [verify] the persona only shows "EET, +0200"; see PERSONA_ISSUES.md
_DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
_MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
           "September", "October", "November", "December"]


def _offset(t, colon=False):
    off = int(t.utcoffset().total_seconds() // 60)
    sign = "+" if off >= 0 else "-"
    h, m = divmod(abs(off), 60)
    return f"{sign}{h:02d}:{m:02d}" if colon else f"{sign}{h:02d}{m:02d}"


def strftime(fmt: str, t: datetime) -> str:
    """GNU date format directives (with the -, _, 0 and ^ flags)."""
    out, i = [], 0
    while i < len(fmt):
        c = fmt[i]
        if c != "%" or i + 1 >= len(fmt):
            out.append(c)
            i += 1
            continue
        i += 1
        flag = ""
        if fmt[i] in "-_0^":
            flag, i = fmt[i], i + 1
        if fmt[i:i + 2] == ":z":
            out.append(_offset(t, True))
            i += 2
            continue
        d = fmt[i] if i < len(fmt) else ""
        i += 1
        iso = t.isocalendar()
        num = {"d": (t.day, 2), "e": (t.day, 2), "H": (t.hour, 2), "I": ((t.hour % 12) or 12, 2),
               "k": (t.hour, 2), "l": ((t.hour % 12) or 12, 2), "m": (t.month, 2), "M": (t.minute, 2),
               "S": (t.second, 2), "j": (t.timetuple().tm_yday, 3), "y": (t.year % 100, 2),
               "C": (t.year // 100, 2), "u": (t.isoweekday(), 1), "w": (t.isoweekday() % 7, 1),
               "V": (iso[1], 2), "U": (int(t.strftime("%U")), 2), "W": (int(t.strftime("%W")), 2),
               "Y": (t.year, 4), "G": (iso[0], 4), "g": (iso[0] % 100, 2)}
        if d in num:
            v, w = num[d]
            if flag == "-":
                out.append(str(v))
            elif flag == "_" or (d in "ekl" and flag != "0"):
                out.append(str(v).rjust(w))
            else:
                out.append(str(v).zfill(w))
            continue
        val = {"a": _DAYS[t.weekday()][:3], "A": _DAYS[t.weekday()], "b": _MONTHS[t.month - 1][:3],
               "h": _MONTHS[t.month - 1][:3], "B": _MONTHS[t.month - 1], "p": "AM" if t.hour < 12 else "PM",
               "P": "am" if t.hour < 12 else "pm", "Z": "UTC" if t.utcoffset() == timedelta(0) else "EET",
               "z": _offset(t), "n": "\n", "t": "\t", "%": "%", "s": str(int(t.timestamp())),
               "N": f"{t.microsecond * 1000:09d}"}.get(d)
        if val is None:
            compound = {"D": "%m/%d/%y", "F": "%Y-%m-%d", "T": "%H:%M:%S", "R": "%H:%M",
                        "r": "%I:%M:%S %p", "c": "%a %b %e %H:%M:%S %Y", "x": "%m/%d/%y",
                        "X": "%H:%M:%S"}.get(d)
            val = strftime(compound, t) if compound else "%" + flag + d
        out.append(val.upper() if flag == "^" else val)
    return "".join(out)


def parse_date(s: str, now: datetime):
    """The -d/-s strings attackers use; None when GNU date would reject them."""
    v = s.strip().lower()
    if v in ("", "now", "today"):
        return now
    if v == "yesterday":
        return now - timedelta(days=1)
    if v == "tomorrow":
        return now + timedelta(days=1)
    m = re.fullmatch(r"@(-?\d+)", v)
    if m:
        return datetime.fromtimestamp(int(m.group(1)), PERSONA_TZ)
    m = re.fullmatch(r"([+-]?\d+)\s*(second|sec|minute|min|hour|day|week)s?(\s+ago)?", v)
    if m:
        n = int(m.group(1)) * (-1 if m.group(3) else 1)
        unit = {"second": "seconds", "sec": "seconds", "minute": "minutes", "min": "minutes",
                "hour": "hours", "day": "days", "week": "weeks"}[m.group(2)]
        return now + timedelta(**{unit: n})
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(s.strip(), fmt).replace(tzinfo=PERSONA_TZ)
        except ValueError:
            continue
    return None


DATE_DEFAULT = "%a %b %e %H:%M:%S %Z %Y"  # coreutils 8.32 default in the C/C.UTF-8 locale
_ISO = {"date": "%Y-%m-%d", "hours": "%Y-%m-%dT%H%:z", "minutes": "%Y-%m-%dT%H:%M%:z",
        "seconds": "%Y-%m-%dT%H:%M:%S%:z", "ns": "%Y-%m-%dT%H:%M:%S,%N%:z"}
_RFC3339 = {"date": "%Y-%m-%d", "seconds": "%Y-%m-%d %H:%M:%S%:z", "ns": "%Y-%m-%d %H:%M:%S.%N%:z"}


@handler("date")
def date_cmd(argv, ctx, stdin):
    args = argv[1:]
    now = datetime.now(PERSONA_TZ)
    fmt, utc, when, set_to = DATE_DEFAULT, False, now, None
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a.startswith("+"):
            fmt = a[1:]
        elif a in ("-u", "--utc", "--universal"):
            utc = True
        elif a in ("-R", "--rfc-email"):
            fmt = "%a, %d %b %Y %H:%M:%S %z"
        elif a == "-I" or a.startswith("--iso-8601") or (a.startswith("-I") and len(a) > 2):
            spec = (a.split("=", 1)[1] if "=" in a else a[2:] if a.startswith("-I") else "") or "date"
            if spec not in _ISO:
                return usage_err("date", f"invalid argument ‘{spec}’ for ‘--iso-8601’")
            fmt = _ISO[spec]
        elif a.startswith("--rfc-3339="):
            spec = a.split("=", 1)[1]
            if spec not in _RFC3339:
                return usage_err("date", f"invalid argument ‘{spec}’ for ‘--rfc-3339’")
            fmt = _RFC3339[spec]
        elif a in ("-d", "--date") or a.startswith("--date="):
            val = a.split("=", 1)[1] if "=" in a else nxt
            if "=" not in a:
                i += 1
            if val is None:
                return usage_err("date", "option requires an argument -- 'd'")
            when = parse_date(val, now)
            if when is None:
                return R(err=f"date: invalid date ‘{val}’", status=1)
        elif a in ("-s", "--set") or a.startswith("--set="):
            set_to = a.split("=", 1)[1] if "=" in a else nxt
            if "=" not in a:
                i += 1
            if set_to is None:
                return usage_err("date", "option requires an argument -- 's'")
        elif a in ("-r", "--reference"):
            import file_tools
            i += 1
            e = file_tools.entry(ctx.vfs, nxt or "")
            if e is None:
                return R(err=f"date: {nxt}: No such file or directory", status=1)
            when = file_tools.mtime(e).replace(tzinfo=PERSONA_TZ)
        elif a.startswith("-"):
            return usage_err("date", f"unrecognized option '{a}'" if a.startswith("--")
                             else f"invalid option -- '{a[1:2]}'")
        else:
            return R(err=f"date: invalid date ‘{a}’", status=1)
        i += 1
    if set_to is not None:
        target = parse_date(set_to, now)
        if target is None:
            return R(err=f"date: invalid date ‘{set_to}’", status=1)
        # date still prints the requested time when setting it fails
        shown = target.astimezone(timezone.utc) if utc else target
        return R(out=strftime(fmt, shown), err="date: cannot set date: Operation not permitted", status=1)
    if utc:
        when = when.astimezone(timezone.utc)
    return R(out=strftime(fmt, when))


_POLKIT = {"set-time": ("org.freedesktop.timedate1.set-time", "Authentication is required to set the system time.",
                        "Failed to set time: Access denied"),
           "set-timezone": ("org.freedesktop.timedate1.set-timezone",
                            "Authentication is required to set the system timezone.",
                            "Failed to set time zone: Access denied"),
           "set-ntp": ("org.freedesktop.timedate1.set-ntp",
                       "Authentication is required to control whether network time synchronization shall be enabled.",
                       "Failed to set ntp: Access denied"),
           "set-local-rtc": ("org.freedesktop.timedate1.set-local-rtc",
                             "Authentication is required to control whether the RTC stores the local or UTC time.",
                             "Failed to set local RTC: Access denied")}  # [verify] polkit texts


@handler("timedatectl")
def timedatectl(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    sub = args[0] if args else "status"
    now = datetime.now(PERSONA_TZ)
    utc = now.astimezone(timezone.utc)
    if sub == "status":
        return R(out=f"               Local time: {strftime('%a %Y-%m-%d %H:%M:%S %Z', now)}\n"
                     f"           Universal time: {strftime('%a %Y-%m-%d %H:%M:%S UTC', utc)}\n"
                     f"                 RTC time: {strftime('%a %Y-%m-%d %H:%M:%S', utc)}\n"
                     f"                Time zone: {TZ_NAME} (EET, +0200)\n"
                     "System clock synchronized: yes\n"
                     "              NTP service: active\n"
                     "          RTC in local TZ: no")  # [verify] systemd 249 layout
    if sub == "show":
        return R(out=f"Timezone={TZ_NAME}\nLocalRTC=no\nCanNTP=yes\nNTP=yes\nNTPSynchronized=yes\n"
                     f"TimeUSec={strftime('%a %Y-%m-%d %H:%M:%S %Z', now)}\n"
                     f"RTCTimeUSec={strftime('%a %Y-%m-%d %H:%M:%S %Z', now)}")  # [verify]
    if sub == "list-timezones":
        return R(out=TZ_NAME)
    if sub in _POLKIT:
        action, msg, failure = _POLKIT[sub]
        return R(out=f"==== AUTHENTICATING FOR {action} ===\n{msg}\n"
                     "Authenticating as: Ubuntu (ubuntu)\nPassword: " + PASSWORD_SENTINEL +
                     "polkit-agent-helper-1: pam_authenticate failed: Authentication failure\n"
                     f"==== AUTHENTICATION FAILED ===\n{failure}", status=1)
    return R(err=f"Unknown command verb {sub}.", status=1)  # [verify]
