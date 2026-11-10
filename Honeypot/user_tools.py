"""
User, process and toolchain commands: getent, chage, groups, users, who, w,
crontab, journalctl, printenv, env, which/type/command, ps, pstree, dmesg,
getcap, capsh, aa-status, pkexec, sudoedit, useradd/userdel, dpkg, apt,
make, gcc, perl, python3, openssl, nc, ftp, eval, bash/sh, timeout.

Interpreters never run attacker code: python3 -c / perl -e are matched
against a few common one-liner shapes (hashing a string literal, printing a
literal, reverse shells) and everything else returns nothing, like a script
with no output. Process and session facts come from the persona tables
(ps aux, w, journalctl), reached through ctx.run so every view agrees.
"""

import re
import secrets
import shlex

import crypt_tools
from sys_tools import R, HANG_SENTINEL, handler, usage_err, abspath, exists, is_dir, write_file

PASSWORD_SENTINEL = "\x00__PASSWORD__\x00"
PATH_DIRS = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin",
             "/usr/games", "/usr/local/games", "/snap/bin"]


def _hang(out: str = "", err: str = "") -> R:
    return R(out=out, err=err, tail=HANG_SENTINEL, status=130)


# ── passwd / group database ─────────────────────────────────────────────

def _db(ctx, label):
    return [ln for ln in ctx.data(label).split("\n") if ln and not ln.startswith("#")]


def _user(ctx, name):
    for ln in _db(ctx, "etc_passwd"):
        f = ln.split(":")
        if f[0] == name or (name.isdigit() and f[2] == name):
            return f
    return None


def _groups_of(ctx, name):
    pw = _user(ctx, name)
    if pw is None:
        return None
    out = []
    for ln in _db(ctx, "etc_group"):
        f = ln.split(":")
        if f[2] == pw[3]:
            out.insert(0, f[0])
        elif name in f[3].split(","):
            out.append(f[0])
    return out


_NETWORKS = "link-local            169.254.0.0"  # [real]
_SERVICES = """tcpmux                1/tcp
echo                  7/tcp
echo                  7/udp
discard               9/tcp sink null
discard               9/udp sink null
systat                11/tcp users
daytime               13/tcp
daytime               13/udp
netstat               15/tcp
qotd                  17/tcp quote
chargen               19/tcp ttytst source
chargen               19/udp ttytst source
ftp-data              20/tcp
ftp                   21/tcp
fsp                   21/udp fspd
ssh                   22/tcp
telnet                23/tcp
smtp                  25/tcp mail
time                  37/tcp timserver
time                  37/udp timserver
whois                 43/tcp nicname
tacacs                49/tcp
tacacs                49/udp
domain                53/tcp
domain                53/udp
bootps                67/udp
bootpc                68/udp
tftp                  69/udp
gopher                70/tcp
finger                79/tcp"""  # [real] first 30 lines of `getent services`
_PROTOCOLS = """ip                    0 IP
hopopt                0 HOPOPT
icmp                  1 ICMP
igmp                  2 IGMP
ggp                   3 GGP
ipencap               4 IP-ENCAP
st                    5 ST
tcp                   6 TCP
egp                   8 EGP
igp                   9 IGP
pup                   12 PUP
udp                   17 UDP
hmp                   20 HMP
xns-idp               22 XNS-IDP
rdp                   27 RDP
iso-tp4               29 ISO-TP4
dccp                  33 DCCP
xtp                   36 XTP
ddp                   37 DDP
idpr-cmtp             38 IDPR-CMTP
ipv6                  41 IPv6
ipv6-route            43 IPv6-Route
ipv6-frag             44 IPv6-Frag
idrp                  45 IDRP
rsvp                  46 RSVP
gre                   47 GRE
esp                   50 IPSEC-ESP
ah                    51 IPSEC-AH
skip                  57 SKIP
ipv6-icmp             58 IPv6-ICMP
ipv6-nonxt            59 IPv6-NoNxt
ipv6-opts             60 IPv6-Opts
rspf                  73 RSPF CPHB
vmtp                  81 VMTP
eigrp                 88 EIGRP
ospf                  89 OSPFIGP
ax.25                 93 AX.25
ipip                  94 IPIP
etherip               97 ETHERIP
encap                 98 ENCAP
pim                   103 PIM
ipcomp                108 IPCOMP
vrrp                  112 VRRP
l2tp                  115 L2TP
isis                  124 ISIS
sctp                  132 SCTP
fc                    133 FC
mobility-header       135 Mobility-Header
udplite               136 UDPLite
mpls-in-ip            137 MPLS-in-IP
manet                 138
hip                   139 HIP
shim6                 140 Shim6
wesp                  141 WESP
rohc                  142 ROHC"""  # [real]


def _hosts(ctx):
    rows = []
    for ln in ctx.data("etc_hosts").split("\n"):
        f = ln.split("#", 1)[0].split()
        if len(f) >= 2:
            rows.append((f[0], f[1:]))
    return rows


@handler("getent")
def getent(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    if not args:
        return R(err="getent: wrong number of arguments\nTry `getent --help' or `getent --usage' for more information.",
                 status=1)  # [verify]
    db, keys = args[0], args[1:]
    if db in ("passwd", "group"):
        rows = _db(ctx, "etc_" + db)
        if not keys:
            return R(out="\n".join(rows))
        hits = [r for k in keys for r in rows if r.split(":")[0] == k or r.split(":")[2] == k]
        return R(out="\n".join(hits), status=0 if len(hits) == len(keys) else 2)
    if db in ("shadow", "gshadow"):
        return R(status=0 if not keys else 2)
    if db in ("hosts", "ahosts", "ahostsv4"):
        rows = _hosts(ctx)
        if not keys:
            return R(out="\n".join(f"{ip:<15} {' '.join(n)}" for ip, n in rows))
        out = []
        for k in keys:
            hit = [(ip, n) for ip, n in rows if k == ip or k in n]
            if hit:
                ip, n = hit[0]
                out.append(f"{ip:<15} {n[0] if k == ip else k}")
        return R(out="\n".join(out), status=0 if len(out) == len(keys) else 2)
    if db == "networks":
        return R(out=_NETWORKS if not keys or keys[0] in ("link-local", "169.254.0.0") else "",
                 status=0 if not keys or keys[0] in ("link-local", "169.254.0.0") else 2)
    if db in ("services", "protocols"):
        table = _SERVICES if db == "services" else _PROTOCOLS
        if not keys:
            return R(out=table)
        out = [ln for k in keys for ln in table.split("\n") if ln.split()[0] == k or
               ln.split()[1].split("/")[0] == k.split("/")[0] or k in ln.split()[2:]][:1]
        return R(out="\n".join(out), status=0 if out else 2)
    if db in ("ethers", "netgroup", "rpc", "aliases", "initgroups"):
        return R(status=2)
    return R(err=f"Unknown database: {db}\nTry `getent --help' or `getent --usage' for more information.",
             status=1)  # [verify]


_CHAGE_USAGE = """Usage: chage [options] LOGIN

Options:
  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY
  -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE
  -h, --help                    display this help message and exit
  -i, --iso8601                 use YYYY-MM-DD when printing dates
  -I, --inactive INACTIVE       set password inactive after expiration
                                to INACTIVE
  -l, --list                    show account aging information
  -m, --mindays MIN_DAYS        set minimum number of days before password
                                change to MIN_DAYS
  -M, --maxdays MAX_DAYS        set maximum number of days before password
                                change to MAX_DAYS
  -R, --root CHROOT_DIR         directory to chroot into
  -P, --prefix PREFIX_DIR       directory prefix
  -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS
      --extrausers              Use the extra users database
"""  # [real] first lines; [verify] tail


@handler("chage")
def chage(argv, ctx, stdin):
    args = argv[1:]
    users = [a for i, a in enumerate(args) if not a.startswith("-") and
             not (i > 0 and args[i - 1] in ("-d", "-E", "-I", "-m", "-M", "-W", "-R", "-P"))]
    if not users or len(users) > 1:
        return R(err=_CHAGE_USAGE.rstrip("\n"), status=2)
    name = users[0]
    if _user(ctx, name) is None:
        return R(err=f"chage: user '{name}' does not exist in /etc/passwd", status=1)  # [verify]
    only_list = all(a in ("-l", "--list", "-i", "--iso8601") for a in args if a.startswith("-"))
    if not only_list or name != ctx.username or ctx.username != "ubuntu":
        return R(err="chage: Permission denied.", status=1)  # [real]
    changed = "2026-02-10" if "-i" in args else "Feb 10, 2026"  # [derived] persona install date
    return R(out=f"Last password change\t\t\t\t\t: {changed}\n"
                 "Password expires\t\t\t\t\t: never\n"
                 "Password inactive\t\t\t\t\t: never\n"
                 "Account expires\t\t\t\t\t\t: never\n"
                 "Minimum number of days between password change\t\t: 0\n"
                 "Maximum number of days between password change\t\t: 99999\n"
                 "Number of days of warning before password expires\t: 7")  # [verify]


@handler("groups")
def groups(argv, ctx, stdin):
    names = [a for a in argv[1:] if not a.startswith("-")]
    if not names:
        return R(out=" ".join(_groups_of(ctx, "ubuntu") or []))
    out, errs = [], []
    for n in names:
        g = _groups_of(ctx, n)
        if g is None:
            errs.append(f"groups: \u2018{n}\u2019: no such user")
        else:
            out.append(f"{n} : {' '.join(g)}")  # [real] "root : root"
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


@handler("users")
def users(argv, ctx, stdin):
    return R(out=ctx.username)


@handler("who")
def who(argv, ctx, stdin):
    args = argv[1:]
    bad = [a for a in args if a.startswith("--") and a not in ("--count", "--heading", "--boot", "--all")]
    if bad:
        return usage_err("who", f"unrecognized option '{bad[0]}'")  # [real]
    if any(a in ("-q", "--count") for a in args):
        return R(out=f"{ctx.username}\n# users=1")  # [real]
    base = ctx.run("who")
    if any(a in ("-H", "--heading") for a in args):
        return R(out="NAME     LINE         TIME             COMMENT\n" + base)
    if any(a in ("-b", "--boot") for a in args):
        return R(out=ctx.run("who -b"))
    return R(out=base)


@handler("w")
def w(argv, ctx, stdin):
    args = "".join(a[1:] for a in argv[1:] if a.startswith("-") and not a.startswith("--"))
    users = [a for a in argv[1:] if not a.startswith("-")]
    bad = [c for c in args if c not in "hsfiuoV"]
    if bad or any(a.startswith("--") for a in argv[1:]):
        return R(err=f"w: invalid option -- '{bad[0] if bad else '-'}'\n\nUsage:\n w [options] [user]", status=1)
    text = ctx.run("w")
    lines = text.split("\n")
    head, cols, rows = lines[0], lines[1], lines[2:]
    if users:
        rows = [r for r in rows if r.split()[0] in users]
    cmd = " ".join(argv)
    rows = [re.sub(r"\S+$", cmd, r) if r.rstrip().endswith(" w") else r for r in rows]
    if "f" in args:
        cols = cols.replace("TTY      FROM             LOGIN@", "TTY        LOGIN@")
        rows = [re.sub(r"^(\S+\s+)(\S+)\s+\S+\s+", lambda m: f"{m.group(1)}{m.group(2):<10} ", r) for r in rows]
    if "s" in args:
        cols = re.sub(r"LOGIN@\s+", "", cols).replace("   JCPU   PCPU", "")
        rows = [re.sub(r"(\s)(\d\d:\d\d)\s+(\S+)\s+\S+\s+\S+\s+", r"\1\3 ", r) for r in rows]
    out = ([] if "h" in args else [head, cols]) + rows
    return R(out="\n".join(out))


# ── crontab ──────────────────────────────────────────────────────────────

@handler("crontab")
def crontab(argv, ctx, stdin):
    args = argv[1:]
    if "-u" in args:
        idx = args.index("-u")
        target = args[idx + 1] if idx + 1 < len(args) else ""
        if target != ctx.username or ctx.username != "ubuntu":
            return R(err="must be privileged to use -u", status=1)  # [real]
        args = args[:idx] + args[idx + 2:]
    tab = getattr(ctx.vfs, "crontab", None)
    flags = "".join(a[1:] for a in args if a.startswith("-") and a != "-")
    files = [a for a in args if not a.startswith("-") or a == "-"]
    if "l" in flags:
        if tab is None:
            return R(err=f"no crontab for {ctx.username}", status=1)  # [real]
        return R(out=tab.rstrip("\n"))
    if "r" in flags:
        if tab is None:
            return R(err=f"no crontab for {ctx.username}", status=1)  # [real]
        ctx.vfs.crontab = None
        return R()
    if "e" in flags:
        return R(err="No modification made")  # [real] (no editor is opened)
    if files:
        src = files[0]
        if src == "-":
            if stdin is None:
                return _hang()
            text = stdin
        else:
            text, e = ctx.fs.read(src)
            if e:
                return R(err=f"{src}: {e}", status=1)  # [real]
        bad = _cron_error(text)
        if bad:
            return R(err=f'"-":{bad}: bad minute\nerrors in crontab file, can\'t install.', status=1)  # [verify]
        ctx.vfs.crontab = text if text.endswith("\n") or not text else text + "\n"
        if ctx.log_net:
            ctx.log_net({"tool": "crontab", "event": "install", "content": text[:2000]})
        return R()
    if stdin is not None:
        ctx.vfs.crontab = stdin
        return R()
    return _hang()


def _cron_error(text):
    for n, ln in enumerate(text.split("\n"), 1):
        s = ln.strip()
        if not s or s.startswith("#") or re.match(r"^[A-Za-z_]\w*\s*=", s) or s.startswith("@"):
            continue
        f = s.split()
        if len(f) < 6 or not re.match(r"^[\d*/,-]+$", f[0]):
            return n
    return 0


# ── journalctl ───────────────────────────────────────────────────────────

_NO_ENTRIES = "-- No entries --"


@handler("journalctl")
def journalctl(argv, ctx, stdin):
    args = argv[1:]
    unit, n_lines, reverse, follow, prio, since, kernel = None, None, False, False, None, None, False
    matches = []
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a in ("-u", "--unit"):
            unit, i = nxt, i + 1
        elif a.startswith("--unit="):
            unit = a.split("=", 1)[1]
        elif a in ("-n", "--lines"):
            n_lines, i = nxt, i + 1
        elif a.startswith("-n") and a[2:].isdigit():
            n_lines = a[2:]
        elif a in ("-p", "--priority"):
            prio, i = nxt, i + 1
        elif a in ("-S", "--since", "-U", "--until"):
            since, i = nxt, i + 1
            if since is None or not re.match(r"^(\d{4}-\d\d-\d\d( \d\d:\d\d(:\d\d)?)?|today|yesterday|now|"
                                             r"-?\d+ ?(h|min|d|s|hours?|days?|minutes?)( ago)?|"
                                             r"\d\d:\d\d(:\d\d)?)$", since or ""):
                return R(err=f"Failed to parse timestamp: {since}", status=1)  # [real]
        elif a in ("-k", "--dmesg"):
            kernel = True
        elif a in ("-r", "--reverse"):
            reverse = True
        elif a in ("-f", "--follow"):
            follow = True
        elif a in ("-x", "-e", "-xe", "-ex", "--no-pager", "-q", "--quiet", "-a", "--all", "-b", "--boot",
                   "--no-hostname", "-l", "--full", "--catalog", "--pager-end", "-xef", "-fx", "-xf"):
            follow = follow or "f" in a.strip("-") and not a.startswith("--")
        elif a == "--list-boots":
            return R(out=ctx.run("journalctl --list-boots"))
        elif a == "--disk-usage":
            return R(out="Archived and active journals take up 24.0M in the file system.")  # [verify]
        elif a.startswith("-") and a not in ("-",):
            if a.startswith("--"):
                return R(err=f"journalctl: unrecognized option '{a}'", status=1)  # [real]
            return R(err=f"journalctl: invalid option -- '{a[1]}'", status=1)
        else:
            matches.append(a)
        i += 1
    for m in matches:
        if "=" not in m and not m.startswith("/"):
            return R(err=f"Failed to add match '{m}': Invalid argument", status=1)  # [real]
    if kernel or prio in ("emerg", "0", "alert", "1"):
        return R(out=_NO_ENTRIES)  # [verify] no kernel/emergency entries modelled
    if unit:
        name = unit[:-8] if unit.endswith(".service") else unit
        if name in ("ssh", "sshd"):
            text = ctx.run("journalctl -u ssh")
        elif name in ("cron",):
            text = "\n".join(ln for ln in ctx.run("journalctl").split("\n") if " CRON[" in ln or "cron" in ln)
        else:
            return R(out=_NO_ENTRIES)  # [real] format
    else:
        text = ctx.run("journalctl")
    lines = [ln for ln in text.split("\n") if ln]
    if n_lines is not None:
        try:
            lines = lines[-int(n_lines):] if int(n_lines) else []
        except ValueError:
            return R(err=f"Failed to parse lines '{n_lines}'.", status=1)
    if reverse:
        lines = lines[::-1]
    if not lines:
        return R(out=_NO_ENTRIES)
    res = R(out="\n".join(lines))
    if follow:
        res.tail = HANG_SENTINEL
    return res


# ── environment and command lookup ───────────────────────────────────────

def _env(ctx):
    text = ctx.data("printenv").replace("__USERNAME__", ctx.username) \
        .replace("__ATTACKER_IP__", ctx.client_ip) \
        .replace("__ATTACKER_PORT__", str(ctx.client_port or 54321))
    env = {}
    for ln in text.split("\n"):
        k, sep, v = ln.partition("=")
        if sep:
            env[k] = v
    env.update(getattr(ctx.vfs, "shell_vars", {}))
    return env


@handler("printenv")
def printenv(argv, ctx, stdin):
    args = argv[1:]
    bad = [a for a in args if a.startswith("-") and a not in ("-0", "--null")]
    if bad:
        if bad[0].startswith("--"):
            return usage_err("printenv", f"unrecognized option '{bad[0]}'")  # [real]
        return usage_err("printenv", f"invalid option -- '{bad[0][1]}'")
    names = [a for a in args if not a.startswith("-")]
    if not names:
        return R(out=ctx.persona("printenv") or "")
    env = _env(ctx)
    out = [env[n] for n in names if n in env]
    return R(out="\n".join(out), status=0 if len(out) == len(names) else 1)


@handler("env")
def env_cmd(argv, ctx, stdin):
    args = argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-i", "--ignore-environment", "-", "-0", "--null"):
            i += 1
        elif a in ("-u", "--unset"):
            i += 2
        elif a.startswith("--") or (a.startswith("-") and len(a) > 1):
            if a.startswith("--"):
                return usage_err("env", f"unrecognized option '{a}'")  # [real]
            return usage_err("env", f"invalid option -- '{a[1]}'")
        elif re.match(r"^[A-Za-z_]\w*=", a):
            i += 1
        else:
            break
    rest = args[i:]
    if not rest:
        return R(out=ctx.persona("env") or "")
    return R(out=ctx.run(" ".join(shlex.quote(x) for x in rest)))


def _absent(ctx):
    return ctx.extra.get("absent", frozenset())


def _lookup(ctx, name):
    if "/" in name:
        return abspath(ctx, name) if exists(ctx, name) and not is_dir(ctx, name) else None
    if name in _absent(ctx):
        return None
    for d in PATH_DIRS:
        node = ctx.vfs._get_dir(d)
        if node is not None and name in node.files:
            # /bin and /sbin are symlinks to /usr/bin and /usr/sbin on 22.04
            return d + "/" + name
    return None


_BUILTINS = set("""alias bg bind break builtin caller cd command compgen complete compopt continue
declare dirs disown echo enable eval exec exit export false fc fg getopts hash help history jobs
kill let local logout mapfile popd printf pushd pwd read readarray readonly return set shift shopt
source suspend test times trap true type typeset ulimit umask unalias unset wait . : [""".split())
_KEYWORDS = set("if then else elif fi case esac for select while until do done in function time { } ! [[ ]] coproc".split())


def _aliases(ctx):
    import shell_builtins  # the session's table (alias/unalias change it)
    return shell_builtins.aliases(ctx.vfs)


def _bashrc_aliases(ctx):
    text, _e = ctx.fs.read("/home/ubuntu/.bashrc")
    out = {}
    for ln in (text or "").split("\n"):
        m = re.match(r"^\s*alias (\w+)='([^']*)'", ln)
        if m:
            out[m.group(1)] = m.group(2)
    return out


@handler("which")
def which(argv, ctx, stdin):
    names = [a for a in argv[1:] if not a.startswith("-")]
    out = []
    for n in names:
        p = _lookup(ctx, n)
        if p:
            out.append(p.replace("/bin/", "/usr/bin/") if p.startswith("/bin/") else
                       p.replace("/sbin/", "/usr/sbin/") if p.startswith("/sbin/") else p)
    return R(out="\n".join(out), status=0 if len(out) == len(names) and names else 1)


@handler("type")
def type_cmd(argv, ctx, stdin):
    names = [a for a in argv[1:] if not a.startswith("-")]
    short = "-t" in argv[1:]
    want_path = "-p" in argv[1:] or "-P" in argv[1:]
    aliases = _aliases(ctx)
    out, errs = [], []
    for n in names:
        if n in aliases and not want_path:
            out.append("alias" if short else f"{n} is aliased to `{aliases[n]}'")
        elif n in _KEYWORDS and not want_path:
            out.append("keyword" if short else f"{n} is a shell keyword")
        elif n in _BUILTINS and not want_path:
            out.append("builtin" if short else f"{n} is a shell builtin")
        else:
            p = _lookup(ctx, n)
            if p:
                p = "/usr" + p if p.startswith(("/bin/", "/sbin/")) else p
                out.append("file" if short else p if want_path else f"{n} is {p}")  # [real] "bash is /usr/bin/bash"
            elif not short and not want_path:
                errs.append(f"-bash: type: {n}: not found")
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs or not out else 0)


@handler("command")
def command_cmd(argv, ctx, stdin):
    args = argv[1:]
    if args and args[0] in ("-v", "-V"):
        verbose = args[0] == "-V"
        aliases = _aliases(ctx)
        out = []
        for n in args[1:]:
            if n in aliases:
                out.append(f"{n} is aliased to `{aliases[n]}'" if verbose else f"alias {n}='{aliases[n]}'")
            elif n in _BUILTINS or n in _KEYWORDS:
                out.append(f"{n} is a shell builtin" if verbose else n)
            else:
                p = _lookup(ctx, n)
                if p:
                    p = "/usr" + p if p.startswith(("/bin/", "/sbin/")) else p
                    out.append(f"{n} is {p}" if verbose else p)
        return R(out="\n".join(out), status=0 if out else 1)
    if not args:
        return R()
    return R(out=ctx.run(" ".join(shlex.quote(a) for a in args)))


# ── processes ────────────────────────────────────────────────────────────

_PS_USAGE = ("\n\nUsage:\n ps [options]\n\n Try 'ps --help <simple|list|output|threads|misc|all>'\n"
             "  or 'ps --help <s|l|o|t|m|a>'\n for additional help text.\n\nFor more details see ps(1).")  # [real]


def _ps_rows(ctx, cmd):
    """Rows of the persona's `ps aux`, with the ps line showing `cmd`."""
    lines = ctx.run("ps aux").split("\n")
    rows = []
    for ln in lines[1:]:
        f = ln.split(None, 10)
        if len(f) < 11:
            continue
        d = dict(zip(["user", "pid", "cpu", "mem", "vsz", "rss", "tty", "stat", "start", "time", "cmd"], f))
        if d["cmd"] == "ps aux":
            d["cmd"] = cmd
        rows.append(d)
    ppid = {}
    for ln in ctx.run("ps -ef").split("\n")[1:]:
        f = ln.split()
        if len(f) > 2:
            ppid[f[1]] = f[2]
    for d in rows:
        d["ppid"] = ppid.get(d["pid"], "539" if d["cmd"] == cmd else "1")
    return rows


_COMM = {"/sbin/init": "systemd"}  # kernel name of PID 1 (matches _PROCS in state_manager)


def _comm(cmd):
    c = cmd.split()[0] if cmd else ""
    if c in _COMM:
        return _COMM[c]
    if c.startswith("["):
        return cmd.strip("[]")
    if c.startswith("-"):
        c = c[1:]
    return c.rstrip(":").rsplit("/", 1)[-1][:15]


_PS_FIELDS = {
    "pid": ("PID", ">7"), "ppid": ("PPID", ">7"), "user": ("USER", "<8"), "uid": ("UID", ">5"),
    "comm": ("COMMAND", "<15"), "cmd": ("CMD", ""), "args": ("COMMAND", ""), "command": ("COMMAND", ""),
    "%cpu": ("%CPU", ">4"), "pcpu": ("%CPU", ">4"), "%mem": ("%MEM", ">4"), "pmem": ("%MEM", ">4"),
    "tty": ("TT", "<8"), "stat": ("STAT", "<4"), "rss": ("RSS", ">5"), "vsz": ("VSZ", ">6"),
    "start": ("STARTED", ">8"), "time": ("TIME", ">8"), "etime": ("ELAPSED", ">11"), "nice": ("NI", ">3"),
}


def _ps_value(d, f):
    return {"pid": d["pid"], "ppid": d["ppid"], "user": d["user"],
            "uid": {"root": "0", "systemd+": "101", "syslog": "104"}.get(d["user"], "1000"),
            "comm": _comm(d["cmd"]), "cmd": d["cmd"], "args": d["cmd"], "command": d["cmd"],
            "%cpu": d["cpu"], "pcpu": d["cpu"], "%mem": d["mem"], "pmem": d["mem"], "tty": d["tty"],
            "stat": d["stat"], "rss": d["rss"], "vsz": d["vsz"], "start": d["start"],
            "time": "00:" + d["time"].zfill(5), "etime": "00:00", "nice": "0"}[f]


_SORT_KEYS = {
    "pid": ("pid", int), "ppid": ("ppid", int), "user": ("user", str), "euser": ("user", str),
    "%cpu": ("cpu", float), "pcpu": ("cpu", float), "%mem": ("mem", float), "pmem": ("mem", float),
    "rss": ("rss", int), "rssize": ("rss", int), "vsz": ("vsz", int), "vsize": ("vsz", int),
    "comm": ("cmd", str), "cmd": ("cmd", str), "args": ("cmd", str), "command": ("cmd", str),
    "start_time": ("start", str), "time": ("time", str), "cputime": ("time", str), "tty": ("tty", str),
}


def _ps_sorted(argv, ctx, stdin, spec, rest):
    """ps ... --sort KEYS: the normal output, rows reordered (stable, PID order on ties)."""
    keys = []
    for k in spec.split(","):
        k = k.strip()
        desc = k.startswith("-")
        name = k.lstrip("+-").lower()
        if name not in _SORT_KEYS:
            return R(err="error: unknown sort specifier" + _PS_USAGE, status=1)  # [verify]
        keys.append((desc,) + _SORT_KEYS[name])
    res = ps(["ps"] + rest, ctx, stdin)
    if res is None or res.status or not res.out:
        return res
    lines = res.out.split("\n")
    head = lines[0].split()
    if "PID" not in head:
        return res
    col = head.index("PID")
    rows = {d["pid"]: d for d in _ps_rows(ctx, " ".join(argv))}

    def val(line, field, conv):
        parts = line.split()
        d = rows.get(parts[col] if len(parts) > col else "")
        try:
            return conv(d[field]) if d else (conv(0) if conv is not str else "")
        except (ValueError, KeyError):
            return conv(0) if conv is not str else ""
    body = lines[1:]
    for desc, field, conv in reversed(keys):
        body = sorted(body, key=lambda ln: val(ln, field, conv), reverse=desc)
    out = "\n".join([lines[0]] + body).replace(" ".join(["ps"] + rest), " ".join(argv))
    return R(out=out)


@handler("ps")
def ps(argv, ctx, stdin):
    cmd = " ".join(argv)
    args = argv[1:]
    spec, rest, i = None, [], 0
    while i < len(args):
        if args[i].startswith("--sort="):
            spec = args[i].split("=", 1)[1]
        elif args[i] == "--sort" and i + 1 < len(args):
            spec = args[i + 1]
            i += 1
        else:
            rest.append(args[i])
        i += 1
    if spec is not None:
        return _ps_sorted(argv, ctx, stdin, spec, rest)
    for a in args:
        if a == "-":
            return R(err="error: garbage option" + _PS_USAGE, status=1)  # [real]
        if a.startswith("--") and a.split("=")[0] not in ("--forest", "--no-headers", "--sort", "-o", "--user"):
            return R(err="error: unknown gnu long option" + _PS_USAGE, status=1)  # [real]
    fields = None
    # -o may be glued to other SysV letters (-eo pid,cmd)
    glued = next((k for k, a in enumerate(args) if re.fullmatch(r"-[a-zA-Z]*o", a) and a != "-o"), None)
    if glued is not None:
        args = args[:glued] + [args[glued][:-1], "-o"] + args[glued + 1:]
    if "-o" in args:
        idx = args.index("-o")
        spec = args[idx + 1] if idx + 1 < len(args) else ""
        fields = [x.strip().lower() for x in spec.replace(" ", ",").split(",") if x.strip()]
        for f in fields:
            if f.split("=")[0] not in _PS_FIELDS:
                return R(err=f'error: unknown user-defined format specifier "{f}"' + _PS_USAGE, status=1)  # [real]
        args = args[:idx] + args[idx + 2:]
    sysv = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    bsd = "".join(a for a in args if not a.startswith("-"))
    bad = [c for c in sysv if c not in "aAdefFlLjuxpHwcyNT"]
    if bad:
        return R(err="error: unsupported SysV option" + _PS_USAGE, status=1)  # [real]
    letters = set(sysv) | set(bsd)
    rows = _ps_rows(ctx, cmd)
    mine = [d for d in rows if d["user"] == ctx.username]
    if fields:
        sel = rows if letters & set("aAex") else [d for d in mine if d["tty"] != "?"]
        heads = [_PS_FIELDS[f][0] for f in fields]
        fmts = [_PS_FIELDS[f][1] for f in fields]
        lines = []
        for vals in [heads] + [[_ps_value(d, f) for f in fields] for d in sel]:
            parts = [format(v, fm) if fm and k < len(fields) - 1 or fm.startswith(">") else v
                     for k, (v, fm) in enumerate(zip(vals, fmts))]
            lines.append(" ".join(parts).rstrip())
        return R(out="\n".join(lines))
    if "f" in bsd or "--forest" in args:
        if "u" in letters or "a" in letters:
            return R(out=ctx.run("ps aux --forest").replace("ps aux --forest", cmd))
    if ("u" in bsd or "u" in sysv and not "x" not in sysv) and ("a" in letters or "x" in letters):
        out = ctx.run("ps aux").replace(" ps aux", " " + cmd, 1) if ("a" in letters) else None
        if out is None:
            hdr = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
            body = [ln for ln in ctx.run("ps aux").split("\n")[1:] if ln.split()[0] == ctx.username]
            out = "\n".join([hdr] + body).replace(" ps aux", " " + cmd)
        return R(out=out)
    if "l" in sysv and ("e" in sysv or "A" in sysv):
        out = ["F S UID          PID    PPID  C PRI  NI ADDR SZ WCHAN  STIME TTY          TIME CMD"]
        for ln in ctx.run("ps -ef").split("\n")[1:]:
            f = ln.split(None, 7)
            if len(f) < 8:
                continue
            uid, pid, pp, c, stime, tty, tm, cmdline = f
            d = next((r for r in rows if r["pid"] == pid), None)
            st = (d["stat"][0] if d else "S")
            sz = str(int(d["vsz"]) // 4) if d else "0"
            if cmdline.startswith("ps "):
                cmdline, st = cmd, "R"
            pri, ni = ("60", "-20") if d and "<" in d["stat"] else ("80", "0")
            fl = "4" if pid == "1" or cmdline.startswith("-bash") else "1" if cmdline.startswith("[") else "0"
            wchan = "-" if st == "R" or cmdline.startswith("[") else "do_sys" if pid == "539" else "-"
            out.append(f"{fl} {st} {uid:<8} {pid:>7} {pp:>7} {c:>2} {pri:>3} {ni:>3} - {sz:>5} {wchan:<6} "
                       f"{stime} {tty:<8} {tm} {cmdline}")  # [derived] from ps -ef + ps aux
        return R(out="\n".join(out))
    if "e" in sysv or "A" in sysv:
        if "f" in sysv:
            return R(out=ctx.run("ps -ef").replace(" ps -ef", " " + cmd))
        out = ["    PID TTY          TIME CMD"]
        for d in rows:
            out.append(f"{d['pid']:>7} {d['tty']:<8} 00:{d['time'].zfill(5)} {_comm(d['cmd'])}")
        return R(out="\n".join(out))
    if "x" in letters or "a" in letters:
        sel = rows if "a" in letters and "x" in letters else mine if "x" in letters else \
            [d for d in rows if d["tty"] != "?"]
        out = ["    PID TTY      STAT   TIME COMMAND"]
        for d in sel:
            out.append(f"{d['pid']:>7} {d['tty']:<8} {d['stat']:<6} {d['time']:>4} {d['cmd']}")
        return R(out="\n".join(out))  # [real] layout of `ps -x`
    if "u" in sysv:
        return R(out=ctx.run("ps").replace(" ps", " ps"))
    if "f" in sysv:
        return R(out="UID          PID    PPID  C STIME TTY          TIME CMD\n" + "\n".join(
            ln for ln in ctx.run("ps -ef").split("\n")[1:] if " pts/0 " in ln).replace(" ps -ef", " " + cmd))
    if "p" in sysv:
        return R(out=ctx.run("ps"))
    return R(out=ctx.run("ps"))


@handler("pstree")
def pstree(argv, ctx, stdin):
    flags = "".join(a[1:] for a in argv[1:] if a.startswith("-"))
    text = ctx.run("pstree")
    if "u" in flags:
        text = (text.replace("systemd-timesyn\n", "systemd-timesyn(systemd-timesync)\n")
                .replace("systemd-resolve\n", "systemd-resolve(systemd-resolve)\n")
                .replace("sshd---sshd---sshd---bash", f"sshd---sshd---sshd({ctx.username})---bash"))  # [derived]
    if "p" in flags:
        pids = {"systemd": 1, "agetty": 388, "cron": 382, "systemd-journal": 102, "systemd-resolve": 401,
                "systemd-timesyn": 234, "systemd-udevd": 131}
        text = re.sub(r"(?<=[-+`|])([a-z][\w-]*)", lambda m: f"{m.group(1)}({pids[m.group(1)]})"
                      if m.group(1) in pids else m.group(1), text)
        text = text.replace("systemd-+", "systemd(1)-+", 1)
        text = text.replace("sshd---sshd---sshd", "sshd(376)---sshd(501)---sshd(538)") \
                   .replace("---bash", "---bash(539)").replace("---pstree", "---pstree(640)")
    return R(out=text)


@handler("dmesg")
def dmesg(argv, ctx, stdin):
    # kernel.dmesg_restrict=1 on Ubuntu 22.04: non-root users cannot read the ring buffer.
    return R(err="dmesg: read kernel buffer failed: Operation not permitted", status=1)  # [verify]


# ── capabilities / MAC ───────────────────────────────────────────────────

_CAPS = [("/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper", "cap_net_bind_service,cap_net_admin=ep"),
         ("/usr/bin/ping", "cap_net_raw=ep"),
         ("/usr/bin/mtr-packet", "cap_net_raw=ep"),
         ("/snap/core20/2318/usr/bin/ping", "cap_net_raw=ep")]  # [real] getcap -r /
_SECURITYFS = ["/sys/kernel/security/integrity/evm/evm_xattrs", "/sys/kernel/security/integrity/evm/evm",
               "/sys/kernel/security/integrity/ima/policy", "/sys/kernel/security/integrity/ima/violations",
               "/sys/kernel/security/integrity/ima/runtime_measurements_count",
               "/sys/kernel/security/integrity/ima/ascii_runtime_measurements",
               "/sys/kernel/security/integrity/ima/binary_runtime_measurements",
               "/sys/kernel/security/apparmor/.null", "/sys/kernel/security/apparmor/revision",
               "/sys/kernel/security/apparmor/.remove", "/sys/kernel/security/apparmor/.replace",
               "/sys/kernel/security/apparmor/.load"]  # [real] first lines of `getcap -r /` stderr


@handler("getcap")
def getcap(argv, ctx, stdin):
    rec = any(a == "-r" for a in argv[1:])
    paths = [a for a in argv[1:] if not a.startswith("-")]
    if not paths:
        return R(err="usage: getcap [-v] [-r] [-h] <filename> [<filename> ...]\n\n"
                     "\tdisplays the capabilities on the queried file(s).", status=1)  # [verify]
    out, err = [], []
    for p in paths:
        full = abspath(ctx, p)
        if rec:
            if full == "/" or "/sys/kernel/security".startswith(full.rstrip("/") + "/"):
                err.extend(f"Failed to get capabilities of file '{f}' (Operation not supported)" for f in _SECURITYFS)
            out.extend(f"{f} {c}" for f, c in _CAPS if full == "/" or f.startswith(full.rstrip("/") + "/"))
        else:
            hit = [c for f, c in _CAPS if f == full]
            if hit:
                out.append(f"{p} {hit[0]}")
            elif not exists(ctx, p):
                err.append(f"Failed to get capabilities of file '{p}' (No such file or directory)")
    return R(out="\n".join(out), err="\n".join(err))


@handler("capsh")
def capsh(argv, ctx, stdin):
    args = argv[1:]
    for a in args:
        m = re.match(r"--uid=(\d+)", a)
        if m and m.group(1) != "1000":
            return R(err=f"Failed to set uid={m.group(1)}: Operation not permitted", status=1)  # [real]
        if a.startswith("--gid=") and a != "--gid=1000":
            return R(err=f"Failed to set gid={a.split('=')[1]}: Operation not permitted", status=1)
    if "--print" in args or not args or args == ["--"]:
        return R(out=ctx.data("capsh_print"))
    return R()


@handler("aa-status", "apparmor_status")
def aa_status(argv, ctx, stdin):
    if "--enabled" in argv:
        return R(status=0)
    lines = ctx.data("aa_status").split("\n")
    out = [ln for ln in lines if "module is loaded" in ln]
    err = [ln for ln in lines if ln and "module is loaded" not in ln]
    return R(out="\n".join(out), err="\n".join(err), status=4 if err else 0)


@handler("systemd-detect-virt")
def detect_virt(argv, ctx, stdin):
    if any(a in ("-c", "--container") for a in argv[1:]):
        return R(out="none", status=1)
    return R(out="amazon")  # [real]


@handler("pkexec")
def pkexec(argv, ctx, stdin):
    if "--version" in argv[1:]:
        return R(out="pkexec version 0.105")  # [real]
    return R(err="pkexec must be setuid root", status=127)  # [real]


@handler("sudoedit")
def sudoedit(argv, ctx, stdin):
    flags = [a for a in argv[1:] if a.startswith("-")]
    for f in flags:
        if f not in ("-u", "-h", "--help", "-V", "-n", "-k"):
            return R(err=f"sudoedit: invalid option -- '{f[1:2]}'\n"
                         "usage: sudoedit [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]\n"
                         "            [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
                         "            [-u user] file ...", status=1)  # [real] first line
    files = [a for a in argv[1:] if not a.startswith("-")]
    if not files:
        return R(err="usage: sudoedit [-ABkNnS] [-r role] [-t type] [-C num] [-D directory]\n"
                     "            [-g group] [-h host] [-p prompt] [-R directory] [-T timeout]\n"
                     "            [-u user] file ...", status=1)
    return R(out=ctx.run("sudo -e " + " ".join(shlex.quote(f) for f in files)))


# ── account management ───────────────────────────────────────────────────

_USERADD_USAGE = """Usage: useradd [options] LOGIN
       useradd -D
       useradd -D [options]

Options:
      --badnames                do not check for bad names
  -b, --base-dir BASE_DIR       base directory for the home directory of the
                                new account
      --btrfs-subvolume-home    use BTRFS subvolume for home directory
  -c, --comment COMMENT         GECOS field of the new account
  -d, --home-dir HOME_DIR       home directory of the new account
  -D, --defaults                print or change default useradd configuration
  -e, --expiredate EXPIRE_DATE  expiration date of the new account
  -f, --inactive INACTIVE       password inactivity period of the new account
  -g, --gid GROUP               name or ID of the primary group of the new
                                account
  -G, --groups GROUPS           list of supplementary groups of the new
                                account
  -h, --help                    display this help message and exit
  -k, --skel SKEL_DIR           use this alternative skeleton directory
  -K, --key KEY=VALUE           override /etc/login.defs defaults
  -l, --no-log-init             do not add the user to the lastlog and
                                faillog databases
  -m, --create-home             create the user's home directory
  -M, --no-create-home          do not create the user's home directory
  -N, --no-user-group           do not create a group with the same name as
                                the user
  -o, --non-unique              allow to create users with duplicate
                                (non-unique) UID
  -p, --password PASSWORD       encrypted password of the new account
  -r, --system                  create a system account
  -R, --root CHROOT_DIR         directory to chroot into
  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files
  -s, --shell SHELL             login shell of the new account
  -u, --uid UID                 user ID of the new account
  -U, --user-group              create a group with the same name as the user
  -Z, --selinux-user SEUSER     use a specific SEUSER for the SELinux user mapping
      --extrausers              Use the extra users database
"""  # [real]
_USERDEL_USAGE = """Usage: userdel [options] LOGIN

Options:
  -f, --force                   force removal of files,
                                even if not owned by user
  -h, --help                    display this help message and exit
  -r, --remove                  remove home directory and mail spool
  -R, --root CHROOT_DIR         directory to chroot into
  -P, --prefix PREFIX_DIR       prefix directory where are located the /etc/* files
      --extrausers              Use the extra users database
  -Z, --selinux-user            remove any SELinux user mapping for the user
"""  # [real]


def _account_tool(usage):
    def fn(argv, ctx, stdin):
        if len(argv) == 1 or "-h" in argv or "--help" in argv:
            return R(err=usage.rstrip("\n") + "\n", status=2)
        return None  # the root-only error table in state_manager answers the rest
    return fn


handler("useradd")(_account_tool(_USERADD_USAGE))
handler("userdel")(_account_tool(_USERDEL_USAGE))


# ── packages and toolchain ───────────────────────────────────────────────

@handler("dpkg")
def dpkg(argv, ctx, stdin):
    if any(a in ("-i", "--install", "-r", "--remove", "-P", "--purge", "--configure") for a in argv[1:]):
        return R(err="dpkg: error: requested operation requires superuser privilege\n"
                     "mkdir: cannot create directory \u2018/run/needrestart\u2019: Permission denied", status=2)  # [real]
    return None


_APT_GIT = {
    "show": """Package: git
Version: 1:2.34.1-1ubuntu1.17
Priority: optional
Section: vcs
Origin: Ubuntu
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Original-Maintainer: Jonathan Nieder <jrnieder@gmail.com>
Bugs: https://bugs.launchpad.net/ubuntu/+filebug
Installed-Size: 18.9 MB
Provides: git-completion, git-core
Depends: libc6 (>= 2.34), libcurl3-gnutls (>= 7.56.1), libexpat1 (>= 2.0.1), libpcre2-8-0 (>= 10.34), zlib1g (>= 1:1.2.0), perl, liberror-perl, git-man (>> 1:2.34.1), git-man (<< 1:2.34.1-.)
Recommends: ca-certificates, patch, less, ssh-client
Suggests: gettext-base, git-daemon-run | git-daemon-sysvinit, git-doc, git-email, git-gui, gitk, gitweb, git-cvs, git-mediawiki, git-svn
Breaks: bash-completion (<< 1:1.90-1), cogito (<= 0.18.2+), dgit (<< 5.1~), git-buildpackage (<< 0.6.5), git-el (<< 1:2.32.0~rc2-1~), gitosis (<< 0.2+20090917-7), gitpkg (<< 0.15), guilt (<< 0.33), openssh-client (<< 1:6.8), stgit (<< 0.15), stgit-contrib (<< 0.15)
Homepage: https://git-scm.com/
Task: cloud-image, ubuntu-wsl, server, ubuntu-server-raspi, kubuntu-desktop, lubuntu-desktop, ubuntustudio-desktop-core, ubuntustudio-desktop
Download-Size: 3174 kB
APT-Sources: http://eu-central-1.ec2.archive.ubuntu.com/ubuntu jammy-updates/main amd64 Packages
Description: fast, scalable, distributed revision control system
 Git is popular version control system designed to handle very large
 projects with speed and efficiency; it is used for many high profile
 open source projects, most notably the Linux kernel.
 .
 Git falls in the category of distributed source code management tools.
 Every Git working directory is a full-fledged repository with full
 revision tracking capabilities, not dependent on network access or a
 central server.
 .
 This package provides the git main components with minimal dependencies.
 Additional functionality, e.g. a graphical user interface and revision
 tree visualizer, tools for interoperating with other VCS's, or a web
 interface, is provided as separate git* packages.
""",
    "depends": """git
  Depends: libc6 (>= 2.34)
  Depends: libcurl3-gnutls (>= 7.56.1)
  Depends: libexpat1 (>= 2.0.1)
  Depends: libpcre2-8-0 (>= 10.34)
  Depends: zlib1g (>= 1:1.2.0)
  Depends: perl
  Depends: liberror-perl
  Depends: git-man (>> 1:2.34.1)
  Depends: git-man (<< 1:2.34.1-.)
  Breaks: bash-completion (<< 1:1.90-1)
  Breaks: <cogito> (<= 0.18.2+)
  Breaks: dgit (<< 5.1~)
  Breaks: git-buildpackage (<< 0.6.5)
  Breaks: <git-el> (<< 1:2.32.0~rc2-1~)
  Breaks: <gitosis> (<< 0.2+20090917-7)
  Breaks: gitpkg (<< 0.15)
  Breaks: guilt (<< 0.33)
  Breaks: openssh-client (<< 1:6.8)
  Breaks: stgit (<< 0.15)
  Breaks: stgit-contrib (<< 0.15)
  Recommends: ca-certificates
  Recommends: patch
  Recommends: less
  Recommends: <ssh-client>
    openssh-client
  Suggests: gettext-base
 |Suggests: git-daemon-run
  Suggests: git-daemon-sysvinit
  Suggests: git-doc
  Suggests: git-email
  Suggests: git-gui
  Suggests: gitk
  Suggests: gitweb
  Suggests: git-cvs
  Suggests: git-mediawiki
  Suggests: git-svn""",
}  # [real]
_APT_WARNING = "\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n"  # [real]


@handler("apt")
def apt(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    # apt prints _APT_WARNING only when stdout is not a terminal; the session has a PTY.
    if len(args) == 2 and args[1] == "git" and args[0] in _APT_GIT:
        return R(out=_APT_GIT[args[0]].rstrip("\n"))
    return None


@handler("make")
def make(argv, ctx, stdin):
    args = argv[1:]
    if any(a in ("--version", "-v") for a in args):
        return R(out="GNU Make 4.3\nBuilt for x86_64-pc-linux-gnu\nCopyright (C) 1988-2020 Free Software Foundation, Inc.\n"
                     "License GPLv3+: GNU GPL version 3 or later <http://gnu.org/licenses/gpl.html>\n"
                     "This is free software: you are free to change and redistribute it.\n"
                     "There is NO WARRANTY, to the extent permitted by law.")  # [real]
    targets = [a for a in args if not a.startswith("-") and "=" not in a]
    has_makefile = any(exists(ctx, f) for f in ("GNUmakefile", "makefile", "Makefile"))
    if not targets and not has_makefile:
        return R(err="make: *** No targets specified and no makefile found.  Stop.", status=2)  # [real]
    if targets and not has_makefile:
        return R(err=f"make: *** No rule to make target '{targets[0]}'.  Stop.", status=2)  # [real]
    return R(out=f"make: Nothing to be done for '{targets[0] if targets else 'all'}'.")  # [verify]


_GCC_VERSION = ("gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0\nCopyright (C) 2021 Free Software Foundation, Inc.\n"
                "This is free software; see the source for copying conditions.  There is NO\n"
                "warranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\n")  # [real]


@handler("gcc", "cc")
def gcc(argv, ctx, stdin):
    args = argv[1:]
    if "--version" in args:
        return R(out=_GCC_VERSION.replace("gcc (", f"{argv[0]} (", 1))
    if args == ["-v"]:
        return R(err="Using built-in specs.\nCOLLECT_GCC=gcc\n"
                     "COLLECT_LTO_WRAPPER=/usr/lib/gcc/x86_64-linux-gnu/11/lto-wrapper\n"
                     "OFFLOAD_TARGET_NAMES=nvptx-none:amdgcn-amdhsa\nOFFLOAD_TARGET_DEFAULT=1\n"
                     "Target: x86_64-linux-gnu\nThread model: posix\n"
                     "gcc version 11.4.0 (Ubuntu 11.4.0-1ubuntu1~22.04.3) ")  # [real] first 5 lines, rest [verify]
    out_name, srcs, i = "a.out", [], 0
    while i < len(args):
        a = args[i]
        if a == "-o" and i + 1 < len(args):
            out_name = args[i + 1]
            i += 1
        elif a.startswith("-o") and len(a) > 2:
            out_name = a[2:]
        elif not a.startswith("-"):
            srcs.append(a)
        i += 1
    if not srcs:
        return R(err=f"{argv[0]}: fatal error: no input files\ncompilation terminated.", status=1)  # [verify]
    missing = [s for s in srcs if not exists(ctx, s)]
    if missing:
        return R(err="\n".join(f"{argv[0]}: error: {s}: No such file or directory" for s in missing) +
                 f"\n{argv[0]}: fatal error: no input files\ncompilation terminated.", status=1)  # [verify]
    # The source is stored, never compiled: the "binary" is a placeholder ELF.
    e = write_file(ctx, out_name, "\x7fELF\x02\x01\x01" + "\0" * 9)
    if e:
        return R(err=f"/usr/bin/ld: cannot open output file {out_name}: {e}\ncollect2: error: ld returned 1 exit status",
                 status=1)
    d, name, full = ctx.vfs._resolve_file(out_name)
    d.file_modes[name] = "-rwxrwxr-x"
    return R()


_PERL_V = """
This is perl 5, version 34, subversion 0 (v5.34.0) built for x86_64-linux-gnu-thread-multi
(with 67 registered patches, see perl -V for more detail)

Copyright 1987-2021, Larry Wall

Perl may be copied only under the terms of either the Artistic License or the
GNU General Public License, which may be found in the Perl 5 source kit.

Complete documentation for Perl, including FAQ lists, should be found on
this system using "man perl" or "perldoc perl".  If you have access to the
Internet, point your browser at http://www.perl.org/, the Perl Home Page.
"""  # [real]

_SOCKET_HINT = re.compile(r"socket|connect|/dev/tcp|fsockopen|IO::Socket|pty\.spawn", re.I)
_IP_PORT = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})['\"]?\s*[,:]\s*['\"]?(\d{1,5})")


def _maybe_reverse_shell(ctx, tool, code):
    """Reverse-shell one-liners: log the callback address and block like a connect()."""
    if "connect" not in code and "/dev/tcp" not in code and "fsockopen" not in code and "IO::Socket" not in code:
        return None
    m = _IP_PORT.search(code)
    if ctx.log_net:
        ctx.log_net({"tool": tool, "event": "reverse_shell", "host": m.group(1) if m else None,
                     "port": int(m.group(2)) if m else None})
    return _hang()


@handler("perl")
def perl(argv, ctx, stdin):
    args = argv[1:]
    if args and args[0] in ("-v", "--version"):
        return R(out=_PERL_V.rstrip("\n"))
    if "-e" in args or "-E" in args:
        flag = "-e" if "-e" in args else "-E"
        code = args[args.index(flag) + 1] if args.index(flag) + 1 < len(args) else ""
        rs = _maybe_reverse_shell(ctx, "perl", code)
        if rs:
            return rs
        m = re.fullmatch(r'\s*print\s*\(?\s*"([^"$@]*)"\s*\)?\s*;?\s*', code) or \
            re.fullmatch(r"\s*print\s*\(?\s*'([^']*)'\s*\)?\s*;?\s*", code)
        if m:
            text = m.group(1).replace("\\n", "\n")
            return R(out=text[:-1] if text.endswith("\n") else text)
        return R()
    scripts = [a for a in args if not a.startswith("-")]
    if scripts:
        if not exists(ctx, scripts[0]):
            return R(err=f'Can\'t open perl script "{scripts[0]}": No such file or directory', status=2)  # [real]
        return R()
    return _hang()


_PY_BANNER = ('Python 3.10.12 (main, Jan 26 2026, 14:55:28) [GCC 11.4.0] on linux\n'
              'Type "help", "copyright", "credits" or "license" for more information.\n>>> ')  # [derived] from sys.version


def _py_literal(expr):
    """Value of a simple string literal expression, or None."""
    expr = expr.strip()
    m = re.fullmatch(r"""[bB]?(['"])(.*?)\1""", expr, re.S)
    if m:
        return m.group(2).encode().decode("unicode_escape", "ignore")
    m = re.fullmatch(r"""(['"])(.*?)\1\s*\*\s*(\d+)""", expr)
    if m and int(m.group(3)) <= 200000:
        return m.group(2) * int(m.group(3))
    return None


def _python_c(ctx, code):
    rs = _maybe_reverse_shell(ctx, "python3", code)
    if rs:
        return rs
    if re.search(r"pty\.spawn\(", code):
        return R()  # spawns an interactive shell; the session just continues
    if re.search(r"print\(\s*sys\.version\s*\)", code):
        return R(out="3.10.12 (main, Jan 26 2026, 14:55:28) [GCC 11.4.0]")  # [real]
    if re.search(r"os\.set(e)?uid\(\s*0\s*\)", code):
        return R(err='Traceback (most recent call last):\n  File "<string>", line 1, in <module>\n'
                     'PermissionError: [Errno 1] Operation not permitted', status=1)  # [real]
    m = re.search(r"hashlib\.(md5|sha1|sha224|sha256|sha384|sha512)\((.+?)\)\.hexdigest\(\)", code)
    if m:
        import hashlib
        val = _py_literal(m.group(2))
        if val is not None:
            return R(out=hashlib.new(m.group(1), val.encode("latin-1", "ignore")).hexdigest())
    m = re.search(r"crypt\.crypt\((.+?)(?:,\s*(.+?))?\)", code)
    if m:
        pw = _py_literal(m.group(1))
        if pw is not None:
            return R(out=crypt_tools.sha_crypt(pw, crypt_tools.salt(16), "sha512"))
    m = re.fullmatch(r"\s*print\((.*)\)\s*;?\s*", code, re.S)
    if m:
        val = _py_literal(m.group(1))
        if val is not None:
            return R(out=val)
    return R()


@handler("python3", "python3.10")
def python3(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        return R(out=_PY_BANNER, tail=HANG_SENTINEL)
    if args[0] in ("-V", "--version"):
        return R(out="Python 3.10.12")
    if "-c" in args:
        i = args.index("-c")
        return _python_c(ctx, args[i + 1] if i + 1 < len(args) else "")
    if args[0] == "-m":
        mod = args[1] if len(args) > 1 else ""
        if mod == "http.server" or mod == "SimpleHTTPServer":
            port = args[2] if len(args) > 2 else "8000"
            return _hang(f"Serving HTTP on 0.0.0.0 port {port} (http://0.0.0.0:{port}/) ...")
        return R(err=f"/usr/bin/python3: No module named {mod}", status=1)
    script = next((a for a in args if not a.startswith("-")), None)
    if script:
        if not exists(ctx, script):
            return R(err=f"python3: can't open file '{abspath(ctx, script)}': [Errno 2] No such file or directory",
                     status=2)  # [verify]
        return R()
    return R()


@handler("openssl")
def openssl(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        return _hang("", "")
    sub = args[0]
    if sub == "version":
        return R(out="OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)")  # [verify]
    if sub == "rand":
        n = next((a for a in args[1:] if a.isdigit()), None)
        if n is None:
            return R(err="rand: Use -help for summary.", status=1)
        n = min(int(n), 65536)
        raw = secrets.token_bytes(n)
        if "-hex" in args:
            return R(out=raw.hex())
        if "-base64" in args:
            import base64
            enc = base64.b64encode(raw).decode()
            return R(out="\n".join(enc[k:k + 64] for k in range(0, len(enc), 64)))
        return R(out=raw.decode("latin-1"))
    if sub == "passwd":
        algo = next((a for a in args[1:] if a in ("-1", "-5", "-6", "-apr1", "-crypt")), "-crypt")
        salt = None
        if "-salt" in args:
            i = args.index("-salt")
            salt = args[i + 1] if i + 1 < len(args) else None
        pws = [a for i, a in enumerate(args[1:], 1) if not a.startswith("-") and args[i - 1] != "-salt"]
        if not pws:
            return R(out="Password: " + PASSWORD_SENTINEL +
                     "Verifying - Password: " + PASSWORD_SENTINEL + "Verify failure\nbad password read", status=1)
        out = []
        for pw in pws:
            if algo == "-1":
                out.append(crypt_tools.md5_crypt(pw, salt or crypt_tools.salt(8)))
            elif algo == "-apr1":
                out.append(crypt_tools.md5_crypt(pw, salt or crypt_tools.salt(8), "$apr1$"))
            elif algo == "-5":
                out.append(crypt_tools.sha_crypt(pw, salt or crypt_tools.salt(16), "sha256"))
            elif algo == "-6":
                out.append(crypt_tools.sha_crypt(pw, salt or crypt_tools.salt(16), "sha512"))
            else:
                return R(err=f"passwd: Unknown option or message digest: crypt", status=1)  # [verify] OpenSSL 3 dropped -crypt
        return R(out="\n".join(out))
    return None


_NC_USAGE = ("usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-M ttl]\n"
             "\t  [-m minttl] [-O length] [-P proxy_username] [-p source_port]\n"
             "\t  [-q seconds] [-s sourceaddr] [-T keyword] [-V rtable] [-W recvlimit]\n"
             "\t  [-w timeout] [-X proxy_protocol] [-x proxy_address[:port]]\n"
             "\t  [destination] [port]")  # [real]


@handler("nc", "netcat", "nc.openbsd")
def nc(argv, ctx, stdin):
    args = argv[1:]
    if any(a.startswith("--") for a in args):
        return R(err="nc: invalid option -- '-'\n" + _NC_USAGE, status=1)  # [real]
    if "-h" in args:
        return R(err="OpenBSD netcat (Debian patchlevel 1.218-4ubuntu1)\n" + _NC_USAGE + "\n\tCommand Summary:\n"
                     "\t\t-4\t\tUse IPv4\n\t\t-6\t\tUse IPv6\n\t\t-b\t\tAllow broadcast", status=1)  # [real] head
    flags = "".join(a[1:] for a in args if a.startswith("-"))
    # OpenBSD nc has no -e/-c exec options (reverse shells use a fifo instead)
    bad = next((c for c in flags if c not in "46bCcDdFhIiklMmNnOPpqrSsTtUuVvWwXxZz"), None)
    if bad:
        return R(err=f"nc: invalid option -- '{bad}'\n" + _NC_USAGE, status=1)  # [real] format, as for '-'
    if "l" in flags:
        return None  # listen mode is answered in state_manager
    vals = [a for k, a in enumerate(args) if not a.startswith("-") and
            not (k > 0 and args[k - 1] in ("-w", "-W", "-p", "-s", "-i", "-q", "-X", "-x", "-I", "-O", "-T"))]
    if len(vals) < 2:
        return R(err=_NC_USAGE, status=1)
    import net_cmds
    host, ports = vals[0], vals[1:]
    ips = net_cmds.resolve(host)
    if not ips:
        return R(err=f"nc: getaddrinfo for host \"{host}\" port {ports[0]}: Name or service not known", status=1)
    ip, kind = ips[0], net_cmds._kind(ips[0])
    if ctx.log_net:
        ctx.log_net({"tool": "nc", "host": host, "ip": ip, "ports": ports, "scan": "z" in flags})
    verbose = "v" in flags
    timeout = "w" in flags or "-w" in args
    # ss -tuln: sshd on 22, the resolver stub on 127.0.0.53:53
    if kind in ("loop", "own"):
        out, status = [], 1
        for p in ports:
            if p == "22" or (p == "53" and ip == "127.0.0.53"):
                status = 0
                if verbose:
                    out.append(f"Connection to {host} {p} port [tcp/{'ssh' if p == '22' else 'domain'}] succeeded!")
            elif verbose or "z" not in flags:
                out.append(f"nc: connect to {host} port {p} (tcp) failed: Connection refused")
        if "z" not in flags and status == 0:
            return R(err="\n".join(out), tail=HANG_SENTINEL)
        return R(err="\n".join(out), status=status)
    if kind == "subnet":
        return R(err="\n".join(f"nc: connect to {host} port {p} (tcp) failed: No route to host" for p in ports),
                 status=1)
    if kind == "private" or "z" in flags:
        # unrouted, or a public host we do not model as listening: the SYN goes unanswered
        if timeout:
            return R(err="\n".join(f"nc: connect to {host} port {p} (tcp) timed out: Operation now in progress"
                                   for p in ports) if verbose or "z" not in flags else "", status=1)
        return R(tail=HANG_SENTINEL)
    return R(tail=HANG_SENTINEL)  # connected to a public host, waiting for data


@handler("ftp")
def ftp(argv, ctx, stdin):
    host = next((a for a in argv[1:] if not a.startswith("-")), None)
    if host is None:
        return R(out="ftp> ", tail=HANG_SENTINEL)  # [real]
    return None


# ── shell-level commands ─────────────────────────────────────────────────

@handler("true", ":")
def true_cmd(argv, ctx, stdin):
    return R()


@handler("false")
def false_cmd(argv, ctx, stdin):
    return R(status=1)


@handler("eval")
def eval_cmd(argv, ctx, stdin):
    line = " ".join(argv[1:])
    return R(out=ctx.run(line)) if line.strip() else R()


def _shell(argv, ctx, stdin):
    sh = argv[0]
    args = argv[1:]
    if "-c" in args:
        i = args.index("-c")
        if i + 1 >= len(args):
            return R(err=f"{sh}: -c: option requires an argument", status=2)
        return R(out=ctx.run(args[i + 1]))
    script = next((a for a in args if not a.startswith("-")), None)
    if script is None:
        if stdin is not None:
            # `curl ... | bash`: the piped script is data, never run
            return R()
        return R()  # an interactive sub-shell; the same prompt keeps working
    if not exists(ctx, script):
        if sh == "sh" or sh == "dash":
            return R(err=f"{sh}: 0: cannot open {script}: No such file", status=2)  # [real]
        return R(err=f"{sh}: {script}: No such file or directory", status=127)  # [real]
    if is_dir(ctx, script):
        return R(err=f"{sh}: {script}: Is a directory" if sh == "bash" else f"{sh}: 0: cannot open {script}: Is a directory",
                 status=126)
    return R()


handler("bash", "sh", "dash", "rbash")(_shell)


@handler("timeout")
def timeout_cmd(argv, ctx, stdin):
    args = argv[1:]
    while args and args[0].startswith("-"):
        args = args[2:] if args[0] in ("-s", "-k", "--signal", "--kill-after") else args[1:]
    if len(args) < 2:
        return usage_err("timeout", "missing operand", 125)
    return R(out=ctx.run(" ".join(shlex.quote(a) for a in args[1:])))


@handler("nohup")
def nohup(argv, ctx, stdin):
    if len(argv) < 2:
        return usage_err("nohup", "missing operand", 125)
    out = ctx.run(" ".join(shlex.quote(a) for a in argv[1:]))
    red = ctx.extra.get("redir") or {}
    to_terminal = not red.get("out")
    m = re.match(r"^-?bash: (?:line 1: )?(.+?): (No such file or directory|command not found|Permission denied)$", out)
    if m:
        # nohup runs the program itself, so it reports the failure (PERSONA_ISSUES 7.1)
        why = "No such file or directory" if m.group(2) == "command not found" else m.group(2)
        head = ("nohup: ignoring input and appending output to 'nohup.out'\n" if to_terminal
                else "nohup: ignoring input\n")
        return R(err=f"{head}nohup: failed to run command '{argv[1]}': {why}",
                 status=126 if why == "Permission denied" else 127)
    if not to_terminal:
        return R(out=out, err="nohup: ignoring input")
    if out:
        write_file(ctx, "nohup.out", out + "\n", append=True)
    return R(err="nohup: ignoring input and appending output to 'nohup.out'")


@handler("id")
def id_other(argv, ctx, stdin):
    """`id USER` for accounts the persona tables do not list (daemon, bin, ...),
    built from /etc/passwd and /etc/group. Plain `id`, `id root`, `id ubuntu`
    and the -u/-g/-n forms for the session user stay in the persona tables."""
    args = argv[1:]
    table = ctx.persona(" ".join(argv))       # the captured forms first (id, id -un, id root)
    if table is not None:
        return R(out=table)
    opts = "".join(a[1:] for a in args if a.startswith("-") and len(a) > 1)
    users = [a for a in args if not a.startswith("-")]
    if len(users) != 1 or set(opts) - set("ugGnr"):
        return None
    name = users[0]
    passwd, _e = ctx.fs.read("/etc/passwd")
    entry = next((ln.split(":") for ln in (passwd or "").split("\n")
                  if ln.split(":")[0] == name or (name.isdigit() and ln.split(":")[2:3] == [name])), None)
    if entry is None or len(entry) < 4:
        return R(err=f"id: '{name}': no such user", status=1)   # [real] coreutils 8.32
    user, uid, gid = entry[0], entry[2], entry[3]
    groups_txt, _e = ctx.fs.read("/etc/group")
    gname = {}
    member = []
    for ln in (groups_txt or "").split("\n"):
        f = ln.split(":")
        if len(f) >= 4:
            gname[f[2]] = f[0]
            if user in f[3].split(",") and f[2] != gid:
                member.append(f[2])
    gids = [gid] + member
    show = (lambda g: gname.get(g, g)) if "n" in opts else (lambda g: g)
    if "u" in opts:
        return R(out=user if "n" in opts else uid)
    if "g" in opts:
        return R(out=show(gid))
    if "G" in opts:
        return R(out=" ".join(show(g) for g in gids))
    groups = ",".join(f"{g}({gname.get(g, g)})" for g in gids)
    return R(out=f"uid={uid}({user}) gid={gid}({gname.get(gid, gid)}) groups={groups}")
