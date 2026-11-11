"""
Persona and system commands of a stock Ubuntu 22.04 EC2 server (Batch D,
2026-11-11): hostnamectl, localectl, resolvectl/systemd-resolve, cloud-init,
chronyc, swapon, ldd, ec2metadata, systemd-analyze, update-alternatives,
iostat/mpstat (sysstat, pulled in by landscape-common), blkid, findmnt,
fdisk, `last reboot`, `systemctl list-timers`.

Every value is read from the existing persona (hostname, kernel, IPs,
disks, IMDS table, boot time, clock); nothing is measured or run.
Markers: [real] seen on a real box, [derived] computed from persona facts,
[verify] still to be checked on a real 22.04 box.
"""

import hashlib
import random
import re
import uuid
from datetime import datetime, timedelta, timezone

import persona_clock
from sys_tools import R, handler, usage_err

HOSTNAME = "ip-172-31-37-204"
FQDN = HOSTNAME + ".eu-central-1.compute.internal"
VPC_DNS = "172.31.0.2"            # route table: 172.31.0.2 via 172.31.32.1
SEARCH = "eu-central-1.compute.internal"
NTP_SERVER = "169.254.169.123"    # Amazon Time Sync Service  [verify] Ubuntu's chrony sources on EC2
# /etc/machine-id: stable for the persona (same value in /var/lib/dbus/machine-id)
MACHINE_ID = hashlib.md5(b"aegis-trap persona " + HOSTNAME.encode()).hexdigest()


def _sm():
    import state_manager as sm   # late import: state_manager imports this module
    return sm


def _imds(path: str) -> str:
    return _sm()._IMDS_RESPONSES.get(path, "")


def _instance_doc() -> dict:
    import json
    try:
        return json.loads(_imds("/latest/dynamic/instance-identity/document"))
    except ValueError:
        return {}


def boot_id() -> str:
    """Same boot ID as journalctl --list-boots."""
    return _sm().persona_boot_id()


def _boot_local() -> datetime:
    return _sm().FAKE_BOOT_TIME.astimezone(persona_clock.TZ)


def _kernel(ctx) -> str:
    return ctx.run("uname -r").strip()


def _pretty_os(ctx) -> str:
    text, _e = ctx.fs.read("/etc/os-release")
    m = re.search(r'^PRETTY_NAME="([^"]*)"', text or "", re.M)
    return m.group(1) if m else "Ubuntu 22.04.5 LTS"


def _polkit(action, message, failure):
    return _sm()._polkit_refusal(action, message, failure)


# ── hostnamectl / localectl ──────────────────────────────────────────────

@handler("hostnamectl")
def hostnamectl(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    verb = args[0] if args else "status"
    if verb == "status":
        doc = _instance_doc()
        return R(out="\n".join([
            f" Static hostname: {HOSTNAME}",
            "       Icon name: computer-vm",
            "         Chassis: vm",
            f"      Machine ID: {MACHINE_ID}",
            f"         Boot ID: {boot_id()}",
            f"  Virtualization: {ctx.run('systemd-detect-virt').strip() or 'amazon'}",
            f"Operating System: {_pretty_os(ctx)}",
            f"          Kernel: Linux {_kernel(ctx)}",
            "    Architecture: x86-64",
            " Hardware Vendor: Amazon EC2",
            f"  Hardware Model: {doc.get('instanceType', 't3.small')}",
        ]))   # [verify] systemd 249 field set
    if verb in ("hostname", "--static", "--transient"):
        return R(out=HOSTNAME)
    if verb in ("set-hostname", "set-icon-name", "set-chassis", "set-deployment", "set-location"):
        if len(args) < 2:
            return R(err="Too few arguments.", status=1)
        if ctx.is_root:
            return R()
        return R(out=_polkit("org.freedesktop.hostname1.set-static-hostname",
                             "Authentication is required to set the statically configured local hostname, "
                             "as well as the pretty hostname.",
                             "Could not set property: Access denied"), status=1)   # [verify]
    return R(err=f'Unknown command verb {verb}.', status=1)


@handler("localectl")
def localectl(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    verb = args[0] if args else "status"
    if verb == "status":
        import core_tools
        return R(out=f"   System Locale: LANG={core_tools.PERSONA_LANG}\n"
                     "       VC Keymap: n/a\n"
                     "      X11 Layout: us\n"
                     "       X11 Model: pc105")   # [verify] cloud image keyboard defaults
    if verb == "list-locales":
        return R(out="C.UTF-8")   # [verify] same list as `locale -a` minus C/POSIX
    if verb.startswith("set-"):
        if ctx.is_root:
            return R()
        return R(out=_polkit("org.freedesktop.locale1.set-locale",
                             "Authentication is required to set the system locale.",
                             "Failed to issue method call: Access denied"), status=1)   # [verify]
    return R(err=f"Unknown command verb {verb}.", status=1)


# ── loginctl (systemd-logind, pid 460) ───────────────────────────────────
# One session: the attacker's own, id 2 (XDG_SESSION_ID, /proc/self/cgroup,
# auth.log "New session 2"), leader = sshd [priv] 501, tty pts/0, no seat.
SESSION_ID = "2"
_SESSION_LEADER = 501

# verb: (polkit action, message, failure)  [verify] texts not captured
_LOGINCTL_POLKIT = {
    "manage": ("org.freedesktop.login1.manage",
               "Authentication is required to manage active sessions, users, and seats."),
    "linger": ("org.freedesktop.login1.set-user-linger",
               "Authentication is required to run programs as a non-logged-in user."),
    "lock": ("org.freedesktop.login1.lock-sessions",
             "Authentication is required to lock or unlock active sessions."),
}
_LOGINCTL_CHANGES = {
    "terminate-session": ("manage", "Could not terminate session: Access denied"),
    "kill-session": ("manage", "Could not kill session: Access denied"),
    "terminate-user": ("manage", "Could not terminate user: Access denied"),
    "kill-user": ("manage", "Could not kill user: Access denied"),
    "terminate-seat": ("manage", "Could not terminate seat: Access denied"),
    "activate": ("manage", "Could not activate session: Access denied"),
    "attach": ("manage", "Could not attach device: Access denied"),
    "flush-devices": ("manage", "Could not flush devices: Access denied"),
    "enable-linger": ("linger", "Could not enable linger: Access denied"),
    "disable-linger": ("linger", "Could not disable linger: Access denied"),
    "lock-session": ("lock", "Could not lock session: Access denied"),
    "unlock-session": ("lock", "Could not unlock session: Access denied"),
    "lock-sessions": ("lock", "Could not lock sessions: Access denied"),
    "unlock-sessions": ("lock", "Could not unlock sessions: Access denied"),
}


def _session_start() -> datetime:
    """Login time: 30 s before now, like the persona's auth.log. [derived]"""
    return persona_clock.now() - timedelta(seconds=30)


@handler("loginctl")
def loginctl(argv, ctx, stdin):
    opts, args, wanted = [], [], []
    it = iter(argv[1:])
    for a in it:
        if a in ("-p", "--property"):
            wanted.append(next(it, ""))
        elif a.startswith("--property="):
            wanted.append(a.split("=", 1)[1])
        elif a.startswith("-p") and len(a) > 2:
            wanted.append(a[2:])
        elif a.startswith("-"):
            opts.append(a)
        else:
            args.append(a)
    legend = "--no-legend" not in opts
    verb = args[0] if args else "list-sessions"
    uid = ctx.run("id -u").strip() or "1000"
    user = ctx.username
    if verb == "list-sessions":
        w = max(len("USER"), len(user))
        row = f"{SESSION_ID:>7} {uid:>4} {user:<{w}}      pts/0"
        head = f"SESSION  UID {'USER':<{w}} SEAT TTY"
        return R(out="\n".join([head, row, "", "1 sessions listed."] if legend else [row]))  # [verify]
    if verb == "list-users":
        w = max(len("USER"), len(user))
        row = f"{uid:>4} {user}"
        return R(out="\n".join([f" UID {'USER':<{w}}".rstrip(), row, "", "1 users listed."]
                               if legend else [row]))  # [verify]
    if verb == "show-session":
        ids = args[1:]
        if not ids:
            return None   # manager properties: not modelled
        for sid in ids:
            if sid != SESSION_ID:
                return R(err=f"Failed to get session path: No session '{sid}' known", status=1)  # [verify]
        start = _session_start()
        mono = int((start - _boot_local()).total_seconds() * 1_000_000)
        props = [
            f"Id={SESSION_ID}", f"User={uid}", f"Name={user}",
            f"Timestamp={start.strftime('%a %Y-%m-%d %H:%M:%S %Z')}", f"TimestampMonotonic={mono}",
            "VTNr=0", "TTY=pts/0", "Remote=yes", f"RemoteHost={ctx.client_ip}", "Service=sshd",
            f"Scope=session-{SESSION_ID}.scope", f"Leader={_SESSION_LEADER}", f"Audit={SESSION_ID}",
            "Type=tty", "Class=user", "Active=yes", "State=active", "IdleHint=no",
            "IdleSinceHint=0", "IdleSinceHintMonotonic=0", "LockedHint=no",
        ]   # [verify] systemd 249 property set and order
        if wanted:
            keys = {k for w_ in wanted for k in w_.split(",")}
            props = [p for p in props if p.split("=", 1)[0] in keys]
        if "--value" in opts:
            props = [p.split("=", 1)[1] for p in props]
        return R(out="\n".join(props))
    if verb in _LOGINCTL_CHANGES:
        if ctx.is_root:
            return R()
        kind, failure = _LOGINCTL_CHANGES[verb]
        action, message = _LOGINCTL_POLKIT[kind]
        return R(out=_polkit(action, message, failure), status=1)   # [verify]
    if verb in ("user-status", "session-status", "seat-status", "show-user", "show-seat",
                "list-seats"):
        # user@1000.service (systemd --user, sd-pam) is not in the process views: not modelled
        return None
    return R(err=f"Unknown command verb {verb}.", status=1)


# ── resolvectl / systemd-resolve ─────────────────────────────────────────

def _resolve_status() -> str:
    return (
        "Global\n"
        "       Protocols: -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n"
        "resolv.conf mode: stub\n"
        "\n"
        "Link 2 (ens5)\n"
        "    Current Scopes: DNS\n"
        "         Protocols: +DefaultRoute +LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported\n"
        f"Current DNS Server: {VPC_DNS}\n"
        f"       DNS Servers: {VPC_DNS}\n"
        f"        DNS Domain: {SEARCH}"
    )   # [verify] systemd 249 layout; DNS server is the VPC resolver from the route table


@handler("resolvectl")
def resolvectl(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    verb = args[0] if args else "status"
    if verb == "status":
        return R(out=_resolve_status())
    if verb == "dns":
        return R(out=f"Global:\nLink 2 (ens5): {VPC_DNS}")
    if verb == "domain":
        return R(out=f"Global:\nLink 2 (ens5): {SEARCH}")
    if verb in ("flush-caches", "reset-statistics", "reset-server-features"):
        return R() if ctx.is_root else R(out=_polkit(
            "org.freedesktop.resolve1.flush-caches" if verb == "flush-caches" else
            "org.freedesktop.resolve1.reset-statistics",
            "Authentication is required to reset name resolution cache." if verb == "flush-caches"
            else "Authentication is required to reset statistics.",
            "Failed to flush caches: Access denied"), status=1)   # [verify]
    return None   # query / statistics: not modelled


@handler("systemd-resolve")
def systemd_resolve(argv, ctx, stdin):
    if "--status" in argv[1:]:
        return R(out=_resolve_status())
    if "--flush-caches" in argv[1:]:
        return resolvectl(["resolvectl", "flush-caches"], ctx, stdin)
    return None


# ── cloud-init ───────────────────────────────────────────────────────────

_QUERY_KEYS = {
    "instance_id": lambda d: d.get("instanceId"), "instance-id": lambda d: d.get("instanceId"),
    "region": lambda d: d.get("region"), "availability_zone": lambda d: d.get("availabilityZone"),
    "availability-zone": lambda d: d.get("availabilityZone"),
    "local_hostname": lambda d: HOSTNAME, "local-hostname": lambda d: HOSTNAME,
    "cloud_name": lambda d: "aws", "cloud-name": lambda d: "aws", "platform": lambda d: "ec2",
    "v1.cloud_name": lambda d: "aws", "v1.region": lambda d: d.get("region"),
    "v1.instance_id": lambda d: d.get("instanceId"), "v1.platform": lambda d: "ec2",
    "v1.availability_zone": lambda d: d.get("availabilityZone"),
    "v1.local_hostname": lambda d: HOSTNAME,
}


@handler("cloud-init")
def cloud_init(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        return R(err="usage: cloud-init [-h] [--version] [--debug] [--force]\n"
                     "                  {init,modules,single,query,features,analyze,devel,collect-logs,clean,status,schema} ...\n"
                     "cloud-init: error: the following arguments are required: subcommand", status=2)  # [verify]
    if args[0] == "status":
        if "--long" in args or "-l" in args:
            return R(out="status: done\nextended_status: done\nboot_status_code: enabled-by-generator\n"
                         f"last_update: {_boot_local().strftime('%a, %d %b %Y %H:%M:%S %z')}\n"
                         "detail:\nDataSourceEc2Local\nerrors: []\nrecoverable_errors: {}")   # [verify]
        return R(out="status: done")
    if args[0] == "query":
        keys = [a for a in args[1:] if not a.startswith("-")]
        if not keys:
            return None   # full instance-data dump not modelled
        val = _QUERY_KEYS.get(keys[0])
        if val is None:
            return R(err=f"ERROR: Undefined jinja variable: \"{keys[0]}\". "
                         "Jinja tried subscripting a value that does not exist.", status=1)  # [verify]
        return R(out=str(val(_instance_doc())))
    return None


# ── chronyc ──────────────────────────────────────────────────────────────

def _ref_id(ip: str) -> str:
    return "".join(f"{int(o):02X}" for o in ip.split("."))


@handler("chronyc")
def chronyc(argv, ctx, stdin):
    args = [a for a in argv[1:] if a not in ("-n", "-c", "-a")]
    verb = args[0] if args else None
    if verb is None:
        return R(out="chrony version 4.2\n"   # [verify] 22.04 ships chrony 4.2
                     "Copyright (C) 1997-2003, 2007, 2009-2021 Richard P. Curnow and others\n"
                     "chrony comes with ABSOLUTELY NO WARRANTY.  This is free software, and\n"
                     "you are welcome to redistribute it under certain conditions.  See the\n"
                     "GNU General Public License version 2 for details.\n\nchronyc> ",
                 tail=_sm()._HANG_SENTINEL, status=130)
    now = datetime.now(persona_clock.TZ)
    rng = random.Random(int(now.timestamp()) // 16)
    if verb == "tracking":
        ref = (now - timedelta(seconds=rng.randint(1, 15))).astimezone(timezone.utc)
        return R(out="\n".join([
            f"Reference ID    : {_ref_id(NTP_SERVER)} ({NTP_SERVER})",
            "Stratum         : 4",
            f"Ref time (UTC)  : {ref.strftime('%a %b %d %H:%M:%S %Y')}",
            f"System time     : 0.{rng.randint(1000, 90000):09d} seconds {'fast' if rng.random() < .5 else 'slow'} of NTP time",
            f"Last offset     : {rng.choice('+-')}0.{rng.randint(1000, 90000):09d} seconds",
            f"RMS offset      : 0.{rng.randint(5000, 60000):09d} seconds",
            "Frequency       : 11.802 ppm slow",
            f"Residual freq   : {rng.choice('+-')}0.00{rng.randint(0, 9)} ppm",
            "Skew            : 0.014 ppm",
            f"Root delay      : 0.000{rng.randint(300000, 700000)} seconds",
            f"Root dispersion : 0.000{rng.randint(100000, 400000)} seconds",
            "Update interval : 16.0 seconds",
            "Leap status     : Normal",
        ]))   # [verify] stratum/frequency values
    if verb == "sources":
        off = rng.randint(2, 40)
        return R(out="MS Name/IP address         Stratum Poll Reach LastRx Last sample               \n"
                     "===============================================================================\n"
                     f"^* {NTP_SERVER:<27}{3:>4}{4:>4}{'377':>6}{rng.randint(1, 15):>6}   "
                     f"-{off}us[  -{off + 3}us] +/-  {rng.randint(200, 400)}us")   # [verify]
    if verb == "sourcestats":
        return R(out="Name/IP Address            NP  NR  Span  Frequency  Freq Skew  Offset  Std Dev\n"
                     "==============================================================================\n"
                     f"{NTP_SERVER:<26} 64  33  1007     -0.001      0.012    -10ns  4890ns")   # [verify]
    if verb in ("makestep", "burst", "online", "offline", "settime"):
        return R(out="501 Not authorised", status=1)   # [verify] non-root over the Unix socket
    return R(out=f"Unrecognized command", status=1)


# ── swapon ───────────────────────────────────────────────────────────────

_SWAPS_HEADER = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority"   # /proc/swaps, no swap on the persona


@handler("swapon")
def swapon(argv, ctx, stdin):
    args = argv[1:]
    if not args or "--show" in args or any(a.startswith("--show=") for a in args):
        return R()                          # no swap configured (free: Swap 0)
    if "-s" in args or "--summary" in args:
        return R(out=_SWAPS_HEADER)        # [verify] util-linux 2.37 prints the header
    targets = [a for a in args if not a.startswith("-")]
    if "-a" in args and not targets:
        return R()                          # fstab has no swap entry
    errs = []
    for t in targets:
        if not ctx.vfs.lookup(ctx.vfs._resolve_path(t)):
            errs.append(f"swapon: cannot open {t}: No such file or directory")
        elif not ctx.is_root:
            errs.append(f"swapon: {t}: swapon failed: Operation not permitted")
        else:
            errs.append(f"swapon: {t}: read swap header failed")   # [verify] file without mkswap
    return R(err="\n".join(errs), status=1 if errs else 0)


# ── ldd ──────────────────────────────────────────────────────────────────

_LIBS = {
    "ls": ["libselinux.so.1", "libc.so.6", "libpcre2-8.so.0"],
    "bash": ["libtinfo.so.6", "libc.so.6"],
    "dash": ["libc.so.6"],
    "cat": ["libc.so.6"], "echo": ["libc.so.6"], "cp": ["libselinux.so.1", "libacl.so.1", "libattr.so.1",
                                                        "libc.so.6", "libpcre2-8.so.0"],
    "id": ["libselinux.so.1", "libc.so.6", "libpcre2-8.so.0"],
}  # [verify] coreutils/bash/dash link sets on 22.04
_ALIAS = {"sh": "dash", "rbash": "bash"}


def _addr(rng) -> str:
    return f"0x00007f{rng.randint(0, 0xffffffffff) & 0xfffffffff000:010x}"


@handler("ldd")
def ldd(argv, ctx, stdin):
    files = [a for a in argv[1:] if not a.startswith("-")]
    if "--version" in argv or "-h" in argv or "--help" in argv:
        return None
    if not files:
        return R(err="ldd: missing file arguments\nTry `ldd --help' for more information.", status=1)
    out, errs, rng = [], [], random.Random()
    for f in files:
        full = ctx.vfs._resolve_path(f)
        found = ctx.vfs.lookup(full)
        if found is None:
            errs.append(f"ldd: {f}: No such file or directory")
            continue
        if found[2]:
            errs.append(f"ldd: {f}: not regular file")
            continue
        name = _ALIAS.get(full.rsplit("/", 1)[-1], full.rsplit("/", 1)[-1])
        in_bin = full.startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/"))
        libs = _LIBS.get(name) if in_bin else None
        if libs is None:
            text, _e = ctx.fs.read(f)
            if in_bin or (text or "").startswith("\x7fELF"):
                return None            # real program we have no link table for
            if len(files) > 1:
                out.append(f"{f}:")
            out.append("\tnot a dynamic executable")
            continue
        if len(files) > 1:
            out.append(f"{f}:")
        out.append(f"\tlinux-vdso.so.1 ({_addr(rng)})")
        for lib in libs:
            out.append(f"\t{lib} => /lib/x86_64-linux-gnu/{lib} ({_addr(rng)})")
        out.append(f"\t/lib64/ld-linux-x86-64.so.2 ({_addr(rng)})")
    status = 1 if errs or any("not a dynamic" in o for o in out) else 0
    return R(out="\n".join(out), err="\n".join(errs), status=status)


# ── ec2metadata ──────────────────────────────────────────────────────────

def _ec2meta_fields() -> list:
    d = _instance_doc()
    return [
        ("ami-id", _imds("/latest/meta-data/ami-id") or d.get("imageId", "")),
        ("availability-zone", d.get("availabilityZone", "")),
        ("instance-id", _imds("/latest/meta-data/instance-id")),
        ("instance-type", d.get("instanceType", "")),
        ("local-hostname", _imds("/latest/meta-data/hostname") or FQDN),
        ("local-ipv4", _imds("/latest/meta-data/local-ipv4")),
        ("public-ipv4", _imds("/latest/meta-data/public-ipv4") or "unavailable"),
        ("user-data", _imds("/latest/user-data") or "unavailable"),
    ]


@handler("ec2metadata")
def ec2metadata(argv, ctx, stdin):
    fields = dict(_ec2meta_fields())
    wanted = [a[2:] for a in argv[1:] if a.startswith("--")]
    if not wanted:
        return R(out="\n".join(f"{k}: {v}" for k, v in _ec2meta_fields()))   # [verify] full key list
    out = []
    for w in wanted:
        if w not in fields:
            return R(err=f"Usage: ec2metadata [options]\nec2metadata: error: unrecognized option --{w}",
                     status=2)   # [verify]
        out.append(fields[w])
    return R(out="\n".join(out))


# ── systemd-analyze ──────────────────────────────────────────────────────

def _boot_times():
    rng = random.Random(int(_sm().FAKE_BOOT_TIME.timestamp()))
    kernel = 2.6 + rng.random() * 0.8          # kern.log shows the root fs resize at ~7.9 s
    user = 8.5 + rng.random() * 3.0
    return kernel, user


@handler("systemd-analyze")
def systemd_analyze(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    verb = args[0] if args else "time"
    if verb != "time":
        return None    # blame / critical-chain / plot not modelled
    k, u = _boot_times()
    return R(out=f"Startup finished in {k:.3f}s (kernel) + {u:.3f}s (userspace) = {k + u:.3f}s \n"
                 f"graphical.target reached after {u - 0.2:.3f}s in userspace")   # [verify]


# ── update-alternatives ──────────────────────────────────────────────────

_ALTERNATIVES = {
    "editor": ["/bin/ed", "/bin/nano", "/usr/bin/vim.basic", "/usr/bin/vim.tiny"],
    "vi": ["/usr/bin/vim.basic", "/usr/bin/vim.tiny"],
    "vim": ["/usr/bin/vim.basic"],
    "view": ["/usr/bin/vim.basic", "/usr/bin/vim.tiny"],
    "pager": ["/bin/less", "/bin/more", "/usr/bin/w.procps"],
    "nc": ["/bin/nc.openbsd"],
    "netcat": ["/bin/nc.openbsd"],
    "awk": ["/usr/bin/gawk", "/usr/bin/mawk"],
    "python3": [],
}  # [verify] stock 22.04 alternatives and the mawk/gawk pair
_ALTERNATIVES = {k: v for k, v in _ALTERNATIVES.items() if v}


@handler("update-alternatives")
def update_alternatives(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        return R(err="update-alternatives: error: need --display, --query, --list, --get-selections, "
                     "--config, --set, --set-selections, --install, --remove, --all, --remove-all or --auto",
                 status=2)   # [verify]
    op = args[0]
    name = args[1] if len(args) > 1 else None
    if op == "--get-selections":
        rows = []
        for n in sorted(_ALTERNATIVES):
            choice = "/bin/nano" if n == "editor" else _ALTERNATIVES[n][0] if n != "pager" else "/bin/less"
            rows.append(f"{n:<28}auto     {choice}")
        return R(out="\n".join(rows))
    if op in ("--list", "--display", "--query", "--config"):
        if name is None:
            return R(err=f"update-alternatives: error: {op} needs <name>", status=2)
        if name not in _ALTERNATIVES:
            return R(err=f"update-alternatives: error: no alternatives for {name}", status=2)
        alts = _ALTERNATIVES[name]
        if op == "--list":
            return R(out="\n".join(alts))
        if op == "--config":
            if not ctx.is_root:
                return R(err=f"update-alternatives: error: unable to create file "
                             f"'/var/lib/dpkg/alternatives/{name}.dpkg-tmp': Permission denied", status=2)
            return None
        return None    # --display/--query: slave links not modelled
    if op in ("--install", "--set", "--remove", "--auto", "--remove-all"):
        if ctx.is_root:
            return None
        return R(err="update-alternatives: error: unable to create file "
                     "'/var/lib/dpkg/alternatives/.dpkg-tmp': Permission denied", status=2)   # [verify]
    return None


# ── iostat / mpstat (sysstat 12.5) ───────────────────────────────────────

def _sysstat_header(ctx) -> str:
    n = ctx.run("nproc").strip() or "2"
    day = datetime.now(persona_clock.TZ).strftime("%m/%d/%y")    # C.UTF-8 date format
    return f"Linux {_kernel(ctx)} ({HOSTNAME}) \t{day} \t_x86_64_\t({n} CPU)"


_DEVICES = [("loop0", 1), ("loop1", 2), ("loop2", 2), ("loop3", 3), ("loop4", 1), ("nvme0n1", 40)]


@handler("iostat")
def iostat(argv, ctx, stdin):
    if any(a.startswith("-") and a not in ("-d", "-c", "-k") for a in argv[1:]):
        return None
    up = (datetime.now(persona_clock.TZ) - _boot_local()).total_seconds() or 1
    rng = random.Random(20261111)   # fixed byte counts: the same every session
    lines = [_sysstat_header(ctx), ""]
    if "-d" not in argv:
        lines += ["avg-cpu:  %user   %nice %system %iowait  %steal   %idle",
                  "           0.00    0.00    0.00    0.00    0.00  100.00", ""]   # [derived] top: 100% idle
    if "-c" not in argv:
        lines.append("Device             tps    kB_read/s    kB_wrtn/s    kB_dscd/s    kB_read    kB_wrtn    kB_dscd")
        for dev, weight in _DEVICES:
            kread = weight * rng.randint(900, 1200) * (1 if dev.startswith("loop") else 60)
            kwrtn = 0 if dev.startswith("loop") else weight * rng.randint(9000, 12000) * 30
            tps = (kread / 8 + kwrtn / 16) / up
            lines.append(f"{dev:<12}{tps:>9.2f}{kread / up:>13.2f}{kwrtn / up:>13.2f}{0:>13.2f}"
                         f"{kread:>11}{kwrtn:>11}{0:>11}")   # [verify] magnitudes
        lines.append("")
    return R(out="\n".join(lines).rstrip("\n") + "\n")


@handler("mpstat")
def mpstat(argv, ctx, stdin):
    nums = [a for a in argv[1:] if a.isdigit()]
    t = datetime.now(persona_clock.TZ).strftime("%H:%M:%S")
    head = (f"{t}     CPU    %usr   %nice    %sys %iowait    %irq   %soft  %steal  %guest  %gnice   %idle")
    row = f"{t}     all    0.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00    0.00  100.00"
    out = _sysstat_header(ctx) + "\n\n" + head + "\n" + row
    if nums:
        return None if len(nums) > 1 else R(out=out, tail=_sm()._HANG_SENTINEL, status=130)
    return R(out=out)


# ── block devices: blkid / findmnt / fdisk ───────────────────────────────

def _partuuid(name: str) -> str:
    return str(uuid.UUID(hashlib.md5(f"{MACHINE_ID}:{name}".encode()).hexdigest()))   # [verify] generated


def _lsblk_rows():
    """(name, fstype, label, uuid) from the persona's lsblk -f table."""
    import sys_info
    return [(r[0], r[8], r[10], r[11]) for r in sys_info._DISKS]


@handler("blkid")
def blkid(argv, ctx, stdin):
    if not ctx.is_root:
        # no readable cache (/run/blkid/blkid.tab) and no access to the devices  [verify]
        return R(status=2)
    out = []
    for name, fstype, label, fs_uuid in _lsblk_rows():
        if name == "nvme0n1":
            continue
        dev = f"/dev/{name}"
        if fstype == "squashfs":
            out.append(f'{dev}: TYPE="squashfs"')
        elif name.startswith("nvme0n1p"):
            parts = []
            if label:
                parts.append(f'LABEL="{label}"')
            if fs_uuid:
                parts.append(f'UUID="{fs_uuid}"')
            if fstype == "ext4":
                parts.append('BLOCK_SIZE="4096"')
            elif fstype == "vfat":
                parts.append('BLOCK_SIZE="512"')
            if fstype:
                parts.append(f'TYPE="{fstype}"')
            parts.append(f'PARTUUID="{_partuuid(name)}"')
            out.append(f"{dev}: " + " ".join(parts))
    return R(out="\n".join(out))


def _mounts():
    """(id, parent, target, source, fstype, options) from the persona mountinfo."""
    sm = _sm()
    rows = []
    for ln in sm.PERSONA_DATA["proc_self_mountinfo"].splitlines():
        pre, _, post = ln.partition(" - ")
        f = pre.split()
        g = post.split()
        if len(f) < 6 or len(g) < 3:
            continue
        source = "/dev/nvme0n1p1" if g[1] == "/dev/root" else g[1]
        vfs_opts = f[5].split(",")
        extra = [o for o in g[2].split(",") if o not in ("rw", "ro") and o not in vfs_opts]
        rows.append((int(f[0]), int(f[1]), f[4], source, g[0], ",".join(vfs_opts + extra)))
    return rows


@handler("findmnt")
def findmnt(argv, ctx, stdin):
    flags = "".join(a[1:] for a in argv[1:] if a.startswith("-") and not a.startswith("--"))
    if any(a.startswith("--") for a in argv[1:]) or set(flags) - set("lnD"):
        return None
    targets = [a for a in argv[1:] if not a.startswith("-")]
    rows = _mounts()
    by_id = {r[0]: r for r in rows}
    head = ("TARGET", "SOURCE", "FSTYPE", "OPTIONS")
    if targets:
        want = ctx.vfs._resolve_path(targets[0])
        picked = [r for r in rows if r[2] == want or r[3] == targets[0]]
        if not picked:
            return R(status=1)
        table = [(r[2], r[3], r[4], r[5]) for r in picked[-1:]]
    elif "l" in flags:
        table = [(r[2], r[3], r[4], r[5]) for r in rows]
    else:
        children = {}
        for r in rows:
            if r[1] in by_id and r[0] != r[1]:
                children.setdefault(r[1], []).append(r)
        root = next(r for r in rows if r[2] == "/")
        table = []

        def walk(r, prefix, last, top):
            branch = "" if top else prefix + ("└─" if last else "├─")
            table.append((branch + r[2], r[3], r[4], r[5]))
            kids = children.get(r[0], [])
            for k, c in enumerate(kids):
                walk(c, "" if top else prefix + ("  " if last else "│ "), k == len(kids) - 1, False)

        walk(root, "", True, True)
    w = [max(len(x[k]) for x in table + [head]) for k in range(3)]
    lines = [] if "n" in flags else [f"{head[0]:<{w[0]}} {head[1]:<{w[1]}} {head[2]:<{w[2]}} {head[3]}"]
    lines += [f"{a:<{w[0]}} {b:<{w[1]}} {c:<{w[2]}} {d}" for a, b, c, d in table]
    return R(out="\n".join(lines))


@handler("fdisk")
def fdisk(argv, ctx, stdin):
    if "-l" not in argv and "--list" not in argv:
        devs = [a for a in argv[1:] if not a.startswith("-")]
        if devs and not ctx.is_root:
            return R(err=f"fdisk: cannot open {devs[0]}: Permission denied", status=1)
        return None
    if not ctx.is_root:
        disks = [r[0] for r in _lsblk_rows() if not r[0].startswith("nvme0n1p")]
        return R(err="\n".join(f"fdisk: cannot open /dev/{d}: Permission denied" for d in disks),
                 status=1)   # [verify] /proc/partitions order
    return None   # root: geometry/identifier not captured


# ── last reboot / systemctl list-timers ──────────────────────────────────

@handler("last")
def last(argv, ctx, stdin):
    args = argv[1:]
    if "reboot" not in args:
        return None       # every other form keeps the persona answer
    full = _sm()._get_dynamic_response("last", ctx.username, ctx.client_ip, ctx.vfs, ctx.client_port) or ""
    rows = [ln for ln in full.splitlines() if ln.startswith("reboot")]
    tail = [ln for ln in full.splitlines() if ln.startswith("wtmp begins")]
    return R(out="\n".join(rows + [""] + tail))


# (unit, activates, OnCalendar kind)  [verify] the stock 22.04 server timer set
_TIMERS = [
    ("apt-daily.timer", "apt-daily.service", "twice"),
    ("apt-daily-upgrade.timer", "apt-daily-upgrade.service", "morning"),
    ("dpkg-db-backup.timer", "dpkg-db-backup.service", "daily"),
    ("e2scrub_all.timer", "e2scrub_all.service", "sunday"),
    ("fstrim.timer", "fstrim.service", "monday"),
    ("logrotate.timer", "logrotate.service", "daily"),
    ("man-db.timer", "man-db.service", "twice"),
    ("motd-news.timer", "motd-news.service", "twice"),
    ("systemd-tmpfiles-clean.timer", "systemd-tmpfiles-clean.service", "boot"),
    ("ua-timer.timer", "ua-timer.service", "6h"),
    ("update-notifier-download.timer", "update-notifier-download.service", "daily"),
    ("update-notifier-motd.timer", "update-notifier-motd.service", "daily"),
]


def _left(delta: timedelta) -> str:
    s = int(abs(delta.total_seconds()))
    if s >= 86400:
        return f"{s // 86400} day{'s' if s // 86400 > 1 else ''} {s % 86400 // 3600}h"
    if s >= 3600:
        return f"{s // 3600}h {s % 3600 // 60}min"
    return f"{s // 60}min {s % 60}s" if s >= 60 else f"{s}s"


def list_timers() -> str:
    now = datetime.now(persona_clock.TZ)
    boot = _boot_local()
    rng = random.Random(int(_sm().FAKE_BOOT_TIME.timestamp()) + 7)
    rows = []
    for unit, act, kind in _TIMERS:
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        if kind == "daily":
            nxt = midnight + timedelta(days=1, minutes=rng.randint(0, 50))
            prev = nxt - timedelta(days=1, minutes=rng.randint(-20, 20))
        elif kind == "twice":
            slot = midnight + timedelta(hours=6 if now.hour < 6 else 18 if now.hour < 18 else 30)
            nxt = slot + timedelta(minutes=rng.randint(0, 600))
            prev = nxt - timedelta(hours=12, minutes=rng.randint(-200, 200))
        elif kind == "morning":
            nxt = midnight + timedelta(days=1 if now.hour >= 6 else 0, hours=6, minutes=rng.randint(0, 59))
            prev = nxt - timedelta(days=1, minutes=rng.randint(-30, 30))
        elif kind in ("sunday", "monday"):
            wd = 6 if kind == "sunday" else 0
            days = (wd - now.weekday()) % 7 or 7
            nxt = midnight + timedelta(days=days, hours=3 if kind == "sunday" else 0,
                                       minutes=10 if kind == "sunday" else rng.randint(0, 59))
            prev = nxt - timedelta(days=7)
        elif kind == "6h":
            nxt = now + timedelta(minutes=rng.randint(10, 350))
            prev = nxt - timedelta(hours=6)
        else:
            nxt = now.replace(hour=boot.hour, minute=boot.minute) + timedelta(days=1, minutes=15)
            while nxt - now > timedelta(days=1):
                nxt -= timedelta(days=1)
            prev = nxt - timedelta(days=1)
        if prev < boot:
            prev = None
        rows.append((nxt, unit, act, prev))
    rows.sort(key=lambda r: r[0])
    fmt = "%a %Y-%m-%d %H:%M:%S %Z"
    table = [("NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES")]
    for nxt, unit, act, prev in rows:
        table.append((nxt.strftime(fmt), _left(nxt - now) + " left",
                      prev.strftime(fmt) if prev else "n/a", (_left(now - prev) + " ago") if prev else "n/a",
                      unit, act))
    w = [max(len(r[k]) for r in table) for k in range(5)]
    lines = ["  ".join(f"{r[k]:<{w[k]}}" for k in range(5)) + "  " + r[5] for r in table]
    lines += ["", f"{len(rows)} timers listed.", "Pass --all to see loaded but inactive timers, too."]
    return "\n".join(lines)   # [verify] column layout of systemd 249
