"""
Network and disk information commands: ip, ifconfig, arp, route, mount,
lsblk, sysctl, ulimit, uname (iproute2 5.15, net-tools 1.60, util-linux
2.37, procps 3.3.17 on Ubuntu 22.04).

Interface, address and disk facts are the persona's (ens5 172.31.37.204/20,
gateway 172.31.32.1, nvme0n1 20G); most strings below match the EC2 captures
in the dataset byte for byte.
"""

import json
import re

from sys_tools import R, handler, usage_err

IFACE, IP4, MAC = "ens5", "172.31.37.204", "06:5e:23:8d:81:f1"
IP6_LL = "fe80::45e:23ff:fe8d:81f1"
GW, GW_MAC, VPC_DNS = "172.31.32.1", "06:60:68:67:27:c7", "172.31.0.2"
GW_NAME = "ip-172-31-32-1.eu-central-1.compute.internal"
DNS_NAME = "ip-172-31-0-2.eu-central-1.compute.internal"
DEVICES = ("lo", IFACE)
ROOT_PERM = "RTNETLINK answers: Operation not permitted"


# ── ip ───────────────────────────────────────────────────────────────────

_IP_USAGE = """Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }
       ip [ -force ] -batch filename
where  OBJECT := { address | addrlabel | fou | help | ila | ioam | l2tp | link |
                   macsec | maddress | monitor | mptcp | mroute | mrule |
                   neighbor | neighbour | netconf | netns | nexthop | ntable |
                   ntbl | route | rule | sr | tap | tcpmetrics |
                   token | tunnel | tuntap | vrf | xfrm }
       OPTIONS := { -V[ersion] | -s[tatistics] | -d[etails] | -r[esolve] |
                    -h[uman-readable] | -iec | -j[son] | -p[retty] |
                    -f[amily] { inet | inet6 | mpls | bridge | link } |
                    -4 | -6 | -M | -B | -0 |
                    -l[oops] { maximum-addr-flush-attempts } | -br[ief] |
                    -o[neline] | -t[imestamp] | -ts[hort] | -b[atch] [filename] |
                    -rc[vbuf] [size] | -n[etns] name | -N[umeric] | -a[ll] |
                    -c[olor]}"""  # [real]

_ROUTES_LOCAL = (f"local 127.0.0.0/8 dev lo proto kernel scope host src 127.0.0.1 \n"
                 f"local 127.0.0.1 dev lo proto kernel scope host src 127.0.0.1 \n"
                 f"broadcast 127.255.255.255 dev lo proto kernel scope link src 127.0.0.1 \n"
                 f"local {IP4} dev {IFACE} proto kernel scope host src {IP4} \n"
                 f"broadcast 172.31.47.255 dev {IFACE} proto kernel scope link src {IP4}")  # [real]
_ROUTES6 = (f"::1 dev lo proto kernel metric 256 pref medium\n"
            f"fe80::/64 dev {IFACE} proto kernel metric 256 pref medium")  # [real]
_ROUTES6_LOCAL = (f"local ::1 dev lo table local proto kernel metric 0 pref medium\n"
                  f"local {IP6_LL} dev {IFACE} table local proto kernel metric 0 pref medium\n"
                  f"multicast ff00::/8 dev {IFACE} table local proto kernel metric 256 pref medium")  # [derived]
_RULES = "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n32767:\tfrom all lookup default"  # [real]
_ROUTE_JSON = ('[{"dst":"default","gateway":"172.31.32.1","dev":"ens5","protocol":"dhcp","prefsrc":"172.31.37.204","metric":100,"flags":[]},'
               '{"dst":"172.31.0.2","gateway":"172.31.32.1","dev":"ens5","protocol":"dhcp","prefsrc":"172.31.37.204","metric":100,"flags":[]},'
               '{"dst":"172.31.32.0/20","dev":"ens5","protocol":"kernel","scope":"link","prefsrc":"172.31.37.204","metric":100,"flags":[]},'
               '{"dst":"172.31.32.1","dev":"ens5","protocol":"dhcp","scope":"link","prefsrc":"172.31.37.204","metric":100,"flags":[]}]')  # [real]

_OBJECTS = {
    "address": "address", "addr": "address", "a": "address", "ad": "address",
    "link": "link", "l": "link", "li": "link",
    "route": "route", "r": "route", "ro": "route", "rou": "route",
    "neighbor": "neigh", "neighbour": "neigh", "neigh": "neigh", "n": "neigh", "nei": "neigh",
    "rule": "rule", "ru": "rule", "maddress": "maddr", "maddr": "maddr", "m": "maddr",
    "netns": "netns", "tunnel": "tunnel", "tuntap": "tuntap", "help": "help",
}
_LIST_VERBS = ("show", "list", "lst", "sh", "ls", "l", "s")
_WRITE_VERBS = ("add", "del", "delete", "change", "replace", "append", "set", "flush", "a", "d")


def _blocks(text):
    """Split `ip addr` output into per-device blocks."""
    out, cur = {}, None
    for line in text.split("\n"):
        m = re.match(r"^\d+: ([^:@]+)", line)
        if m:
            cur = m.group(1)
            out[cur] = []
        if cur:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def _ip_addr(ctx, args, fam, brief):
    dev = None
    rest = [a for a in args if a not in _LIST_VERBS]
    if rest and rest[0] == "dev":
        rest = rest[1:]
    if rest:
        dev = rest[0]
        if dev not in DEVICES:
            return R(err=f'Device "{dev}" does not exist.', status=1)  # [real]
    if brief:
        rows = {"lo": "lo               UNKNOWN        127.0.0.1/8 ::1/128 ",
                IFACE: f"{IFACE}             UP             {IP4}/20 {IP6_LL}/64 "}  # [derived] from ip -br a
        if fam == "4":
            rows = {"lo": "lo               UNKNOWN        127.0.0.1/8 ", IFACE: f"{IFACE}             UP             {IP4}/20 "}
        elif fam == "6":
            rows = {"lo": "lo               UNKNOWN        ::1/128 ", IFACE: f"{IFACE}             UP             {IP6_LL}/64 "}
        return R(out="\n".join(v for k, v in rows.items() if dev in (None, k)))
    label = {"4": "ip_4_addr", "6": "ip_6_addr"}.get(fam, "ip_a")
    text = ctx.data(label)
    if dev:
        text = _blocks(text).get(dev, "")
    return R(out=text)


def _ip_link(ctx, args, brief):
    rest = [a for a in args if a not in _LIST_VERBS]
    if rest and rest[0] in ("set", "add", "del", "delete"):
        verb, rest = rest[0], rest[1:]
        if rest and rest[0] == "dev":
            rest = rest[1:]
        name = rest[0] if rest else ""
        if verb == "set" and name not in DEVICES:
            return R(err=f'Cannot find device "{name}"', status=1)  # [real]
        return R(err=ROOT_PERM, status=2)
    if rest and rest[0] == "dev":
        rest = rest[1:]
    dev = rest[0] if rest else None
    if dev and dev not in DEVICES:
        return R(err=f'Device "{dev}" does not exist.', status=1)
    if brief:
        rows = {"lo": "lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP> ",
                IFACE: f"{IFACE}             UP             {MAC} <BROADCAST,MULTICAST,UP,LOWER_UP> "}  # [derived]
        return R(out="\n".join(v for k, v in rows.items() if dev in (None, k)))
    text = ctx.data("ip_link")
    return R(out=_blocks(text).get(dev, "") if dev else text)


def _ip_route(ctx, args, fam, as_json):
    rest = [a for a in args if a not in _LIST_VERBS]
    if rest and rest[0] in _WRITE_VERBS:
        target = rest[1] if len(rest) > 1 else ""
        if rest[0] in ("add", "a", "append", "replace", "change") and target and target != "default" and \
                not re.match(r"^[\d.]+(/\d+)?$|^[0-9a-fA-F:]+(/\d+)?$", target):
            return R(err=f'Error: any valid prefix is expected rather than "{target}".', status=1)  # [real]
        return R(err=ROOT_PERM, status=2)
    if rest and rest[0] == "get":
        dst = rest[1] if len(rest) > 1 else ""
        if dst.startswith("127.") or dst == IP4:
            return R(out=f"local {dst} dev lo src {dst if dst.startswith('127.') else IP4} uid 1000 \n    cache <local> ")
        return R(out=f"{dst} via {GW} dev {IFACE} src {IP4} uid 1000 \n    cache ")  # [derived]
    table = None
    if "table" in rest:
        i = rest.index("table")
        table = rest[i + 1] if i + 1 < len(rest) else None
    if as_json:
        return R(out=_ROUTE_JSON)
    main = ctx.data("ip_route")
    if fam == "6":
        return R(out=_ROUTES6 if table != "local" else _ROUTES6_LOCAL)
    if table in (None, "main"):
        return R(out=main)
    if table == "local":
        return R(out=_ROUTES_LOCAL)
    if table == "all":
        local = "\n".join(re.sub(r"^(\S+ \S+ dev \S+) ", r"\1 table local ", ln) for ln in _ROUTES_LOCAL.split("\n"))
        return R(out=main.rstrip() + " \n" + local + "\n" + _ROUTES6 + "\n" + _ROUTES6_LOCAL)  # [derived]
    if table == "default":
        return R(out="")
    return R(err="Error: argument \"%s\" is wrong: table id value is invalid\n" % table, status=1)


@handler("ip")
def ip(argv, ctx, stdin):
    args = argv[1:]
    fam = None
    brief = as_json = False
    while args and args[0].startswith("-"):
        o = args.pop(0)
        if o in ("-4", "-6"):
            fam = o[1]
        elif o in ("-br", "-brief", "--brief"):
            brief = True
        elif o in ("-j", "-json", "--json"):
            as_json = True
        elif o in ("-p", "-pretty", "-s", "-stats", "-d", "-details", "-c", "-color", "-o", "-oneline", "-N", "-n"):
            pass
        elif o in ("-V", "-Version"):
            return R(out="ip utility, iproute2-5.15.0, libbpf 0.5.0")  # [verify]
        elif o.startswith("-f"):
            if args:
                f = args.pop(0)
                fam = {"inet": "4", "inet6": "6"}.get(f, fam)
        else:
            return R(err=f'Option "{o}" is unknown, try "ip -help".', status=255)  # [verify]
    if not args:
        return R(err=_IP_USAGE, status=255)
    obj = _OBJECTS.get(args[0])
    sub = args[1:]
    if obj is None:
        return R(err=f'Object "{args[0]}" is unknown, try "ip help".', status=255)  # [verify]
    if obj == "help":
        return R(err=_IP_USAGE, status=255)
    known = {"address": _LIST_VERBS + _WRITE_VERBS + ("dev",) + DEVICES,
             "route": _LIST_VERBS + _WRITE_VERBS + ("get", "table")}.get(obj)
    if known and sub and sub[0] not in known:
        return R(err=f'Command "{sub[0]}" is unknown, try "ip {obj} help".', status=255)  # [real]
    if obj == "address":
        if sub and sub[0] in _WRITE_VERBS:
            rest = [a for a in sub[1:] if a != "dev"]
            if len(rest) >= 2 and rest[-1] not in DEVICES:
                return R(err=f'Cannot find device "{rest[-1]}"', status=1)
            return R(err=ROOT_PERM, status=2)
        return _ip_addr(ctx, sub, fam, brief)
    if obj == "link":
        return _ip_link(ctx, sub, brief)
    if obj == "route":
        return _ip_route(ctx, sub, fam, as_json)
    if obj == "neigh":
        if sub and sub[0] in _WRITE_VERBS:
            return R(err=ROOT_PERM, status=2)
        return R(out=ctx.data("ip_neigh"))
    if obj == "rule":
        if sub and sub[0] in _WRITE_VERBS:
            return R(err=ROOT_PERM, status=2)
        return R(out=_RULES)
    if obj == "netns":
        return R(out="")
    return None


# ── ifconfig / arp / route ───────────────────────────────────────────────

def _ifconfig_blocks(ctx):
    return {b.split(":", 1)[0]: b for b in ctx.data("ifconfig").split("\n\n")}


@handler("ifconfig")
def ifconfig(argv, ctx, stdin):
    args = argv[1:]
    if args and args[0].startswith("--"):
        return R(err=f"ifconfig: option `{args[0]}' not recognised.\nifconfig: `--help' gives usage information.",
                 status=1)  # [real]
    if args == ["-s"] or args == ["-a", "-s"] or args == ["-s", "-a"]:
        lines = ctx.data("ifconfig")
        rx = re.findall(r"RX packets (\d+)", lines)
        tx = re.findall(r"TX packets (\d+)", lines)
        return R(out="Iface      MTU    RX-OK RX-ERR RX-DRP RX-OVR    TX-OK TX-ERR TX-DRP TX-OVR Flg\n"
                     f"{IFACE}      9001 {rx[0]:>8}      0      0 0 {tx[0]:>13}      0      0      0 BMRU\n"
                     f"lo       65536 {rx[1]:>8}      0      0 0 {tx[1]:>13}      0      0      0 LRU")  # [real] layout
    blocks = _ifconfig_blocks(ctx)
    if not args or args in (["-a"],):
        return R(out=ctx.data("ifconfig"))
    name = args[0]
    if name in ("up", "down"):
        bad = args[1] if len(args) > 1 else ""
        return R(err=f"{bad}: Host name lookup failure\nifconfig: `--help' gives usage information.", status=1)  # [real]
    if name not in blocks:
        if len(args) == 1:
            return R(err=f"{name}: error fetching interface information: Device not found", status=1)  # [verify]
        return R(err="SIOCSIFFLAGS: No such device" if args[1] in ("up", "down") else "SIOCSIFADDR: No such device",
                 status=1)  # [verify]
    if len(args) == 1:
        return R(out=blocks[name])
    if args[1] in ("up", "down", "promisc", "-promisc", "mtu", "hw"):
        return R(err="SIOCSIFFLAGS: Operation not permitted", status=1)  # [verify]
    return R(err="SIOCSIFADDR: Operation not permitted\nSIOCSIFFLAGS: Operation not permitted", status=1)  # [verify]


_ARP_HDR = "Address                  HWtype  HWaddress           Flags Mask            Iface"  # [real]


@handler("arp")
def arp(argv, ctx, stdin):
    args = argv[1:]
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    vals = [a for a in args if not a.startswith("-")]
    iface = None
    if "i" in flags and vals:
        iface = vals[0]
    if "d" in flags:
        return R(err="SIOCDARP(dontpub): Operation not permitted", status=1)  # [real]
    if "s" in flags:
        return R(err="SIOCSARP: Invalid argument" if vals and vals[0].startswith("127.") else
                 "SIOCSARP: Operation not permitted", status=1)  # [real] / [verify]
    if "f" in flags:
        f = vals[0] if vals else "/etc/ethers"
        return R(err=f"arp: cannot open etherfile {f} !", status=255)  # [real]
    if iface is not None and iface != IFACE:
        return R(err="arp: in 1 entries no match found.", status=1)  # [real]
    if "a" in flags:
        host = "?" if "n" in flags else GW_NAME
        return R(out=f"{host} ({GW}) at {GW_MAC} [ether] on {IFACE}")  # [real]
    host = GW if "n" in flags else GW_NAME[:23]
    out = f"{_ARP_HDR}\n{host:<24} ether   {GW_MAC}   C                     {IFACE}"
    if "v" in flags:
        out += "\nEntries: 1\tSkipped: 0\tFound: 1"  # [real]
    return R(out=out)


_ROUTE_USAGE = """Usage: route [-nNvee] [-FC] [<AF>]           List kernel routing tables
       route [-v] [-FC] {add|del|flush} ...  Modify routing table for AF.

       route {-h|--help} [<AF>]              Detailed usage syntax for specified AF.
       route {-V|--version}                  Display version/author and exit.

        -v, --verbose            be verbose
        -n, --numeric            don't resolve names
        -e, --extend             display other/more information
        -F, --fib                display Forwarding Information Base (default)
        -C, --cache              display routing cache instead of FIB

  <AF>=Use -4, -6, '-A <af>' or '--<af>'; default: inet
  List of possible address families (which support routing):
    inet (DARPA Internet) inet6 (IPv6) ax25 (AMPR AX.25)
    netrom (AMPR NET/ROM) ipx (Novell IPX) ddp (Appletalk DDP)
    x25 (CCITT X.25) """  # [real]


@handler("route")
def route(argv, ctx, stdin):
    args = argv[1:]
    vals = [a for a in args if not a.startswith("-")]
    if vals:
        if vals[0] in ("add", "del", "flush"):
            return R(err="SIOCADDRT: Operation not permitted" if vals[0] == "add" else
                     "SIOCDELRT: Operation not permitted", status=7)  # [verify]
        return R(err=_ROUTE_USAGE, status=4)
    numeric = any(a.startswith("-") and not a.startswith("--") and "n" in a for a in args) or "--numeric" in args
    head = "Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface"
    if numeric:
        rows = [f"0.0.0.0         {GW}     0.0.0.0         UG    100    0        0 {IFACE}",
                f"{VPC_DNS}      {GW}     255.255.255.255 UGH   100    0        0 {IFACE}",
                f"172.31.32.0     0.0.0.0         255.255.240.0   U     100    0        0 {IFACE}",
                f"{GW}     0.0.0.0         255.255.255.255 UH    100    0        0 {IFACE}"]  # [real]
    else:
        rows = [f"default         ip-172-31-32-1. 0.0.0.0         UG    100    0        0 {IFACE}",
                f"ip-172-31-0-2.e ip-172-31-32-1. 255.255.255.255 UGH   100    0        0 {IFACE}",
                f"172.31.32.0     0.0.0.0         255.255.240.0   U     100    0        0 {IFACE}",
                f"ip-172-31-32-1. 0.0.0.0         255.255.255.255 UH    100    0        0 {IFACE}"]  # [real]
    return R(out=head + "\n" + "\n".join(rows))


# ── mount ────────────────────────────────────────────────────────────────

def _mounts(ctx):
    """(source, target, fstype, options) from the persona's mountinfo."""
    rows = []
    for line in ctx.data("proc_self_mountinfo").split("\n"):
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        lf, rf = left.split(), right.split()
        if len(lf) < 6 or len(rf) < 3:
            continue
        target, mopts = lf[4], lf[5].split(",")
        fstype, source, sopts = rf[0], rf[1], rf[2].split(",")
        if source == "/dev/root":
            source = "/dev/nvme0n1p1"
        opts = mopts + [o for o in sopts if o not in ("rw", "ro") and o not in mopts]
        rows.append((source, target, fstype, ",".join(opts)))
    return rows


_LABELS = {"/dev/nvme0n1p1": "cloudimg-rootfs", "/dev/nvme0n1p15": "UEFI"}


@handler("mount")
def mount(argv, ctx, stdin):
    args = argv[1:]
    types, show_labels, vals = None, False, []
    i = 0
    opts = None
    while i < len(args):
        a = args[i]
        if a == "-t" and i + 1 < len(args):
            types = args[i + 1].split(",")
            i += 1
        elif a == "-o" and i + 1 < len(args):
            opts = args[i + 1]
            i += 1
        elif a == "-l":
            show_labels = True
        elif a.startswith("-"):
            pass
        else:
            vals.append(a)
        i += 1
    if vals or (opts and "remount" in opts):
        target = vals[-1] if vals else "/"
        if opts and "loop" in opts and len(vals) >= 2:
            return R(err=f"mount: {target}: failed to setup loop device for {vals[0]}.", status=32)  # [real]
        return R(err=f"mount: {target}: must be superuser to use mount.", status=32)  # [real]
    lines = []
    for src, tgt, fst, o in _mounts(ctx):
        if types and fst not in types:
            continue
        line = f"{src} on {tgt} type {fst} ({o})"
        if show_labels and src in _LABELS:
            line += f" [{_LABELS[src]}]"
        lines.append(line)
    return R(out="\n".join(lines))


# ── lsblk ────────────────────────────────────────────────────────────────

# name, maj:min, rm, size, bytes, ro, type, mountpoint, fstype, fsver, label, uuid, fsavail, fsuse%, parent
_DISKS = [
    ("loop0", "7:0", "0", "27.8M", 29114368, "1", "loop", "/snap/amazon-ssm-agent/12322", "squashfs", "4.0", "", "", "0", "100%", None),
    ("loop1", "7:1", "0", "74M", 77549568, "1", "loop", "/snap/core22/2292", "squashfs", "4.0", "", "", "0", "100%", None),
    ("loop2", "7:2", "0", "63.8M", 66871296, "1", "loop", "/snap/core20/2686", "squashfs", "4.0", "", "", "0", "100%", None),
    ("loop3", "7:3", "0", "91.4M", 95842304, "1", "loop", "/snap/lxd/36918", "squashfs", "4.0", "", "", "0", "100%", None),
    ("loop4", "7:4", "0", "48.1M", 50421760, "1", "loop", "/snap/snapd/25935", "squashfs", "4.0", "", "", "0", "100%", None),
    ("nvme0n1", "259:0", "0", "20G", 21474836480, "0", "disk", "", "", "", "", "", "", "", None),
    ("nvme0n1p1", "259:1", "0", "19.9G", 21358427648, "0", "part", "/", "ext4", "1.0", "cloudimg-rootfs",
     "2c2574b7-de75-4c93-ba58-7a715ae01e23", "17.2G", "10%", "nvme0n1"),
    ("nvme0n1p14", "259:2", "0", "4M", 4194304, "0", "part", "", "", "", "", "", "", "", "nvme0n1"),
    ("nvme0n1p15", "259:3", "0", "106M", 111149056, "0", "part", "/boot/efi", "vfat", "FAT32", "UEFI",
     "70E4-9D9E", "98.3M", "6%", "nvme0n1"),
]  # [real] lsblk, -b, -f, -o ... captures
_COLS = {"NAME": 0, "MAJ:MIN": 1, "RM": 2, "SIZE": 3, "RO": 5, "TYPE": 6, "MOUNTPOINT": 7,
         "MOUNTPOINTS": 7, "FSTYPE": 8, "FSVER": 9, "LABEL": 10, "UUID": 11, "FSAVAIL": 12,
         "FSUSE%": 13, "OWNER": None, "GROUP": None, "MODE": None, "PATH": None, "KNAME": 0,
         "PKNAME": 14, "MODEL": None, "SERIAL": None, "STATE": None}
_RIGHT = {"MAJ:MIN", "RM", "SIZE", "RO", "FSAVAIL", "FSUSE%"}
_DEFAULT = ["NAME", "MAJ:MIN", "RM", "SIZE", "RO", "TYPE", "MOUNTPOINTS"]
_FS = ["NAME", "FSTYPE", "FSVER", "LABEL", "UUID", "FSAVAIL", "FSUSE%", "MOUNTPOINTS"]
_PERMS = ["NAME", "SIZE", "OWNER", "GROUP", "MODE"]


def _cell(dev, col, as_bytes, paths):
    if col in ("NAME", "KNAME"):
        return ("/dev/" if paths else "") + dev[0]
    if col == "PATH":
        return "/dev/" + dev[0]
    if col == "SIZE" and as_bytes:
        return str(dev[4])
    if col in ("OWNER",):
        return "root"
    if col == "GROUP":
        return "disk"
    if col == "MODE":
        return "brw-rw----"
    if col == "MODEL":
        return "Amazon Elastic Block Store" if dev[6] == "disk" else ""
    if col == "STATE":
        return "live" if dev[6] == "disk" else ""
    idx = _COLS.get(col)
    if idx is None:
        return ""
    v = dev[idx]
    return "" if v is None else str(v)


@handler("lsblk")
def lsblk(argv, ctx, stdin):
    cols, as_bytes, paths, mode, nodeps, noheader = None, False, False, "tree", False, False
    i, args = 0, argv[1:]
    while i < len(args):
        a = args[i]
        if a in ("-o", "--output") and i + 1 < len(args):
            cols = [c.upper() for c in args[i + 1].split(",")]
            i += 1
        elif a.startswith("--output="):
            cols = [c.upper() for c in a.split("=", 1)[1].split(",")]
        elif a.startswith("-") and not a.startswith("--"):
            for ch in a[1:]:
                if ch == "a":
                    pass
                elif ch == "b":
                    as_bytes = True
                elif ch == "p":
                    paths = True
                elif ch == "l":
                    mode = "list"
                elif ch == "r":
                    mode = "raw"
                elif ch == "J":
                    mode = "json"
                elif ch == "f":
                    cols = list(_FS)
                elif ch == "m":
                    cols = list(_PERMS)
                elif ch == "d":
                    nodeps = True
                elif ch == "n":
                    noheader = True
                else:
                    return usage_err("lsblk", f"invalid option -- '{ch}'")  # [real]
        elif a.startswith("--"):
            pass
        i += 1
    cols = cols or list(_DEFAULT)
    unknown = [c for c in cols if c not in _COLS]
    if unknown:
        return R(err=f"lsblk: unknown column: {unknown[0]}", status=1)  # [verify]
    devs = [d for d in _DISKS if not (nodeps and d[14])]
    if mode == "json":
        return R(out=_lsblk_json(devs, cols, as_bytes, paths))
    rows = []
    for d in devs:
        cells = [_cell(d, c, as_bytes, paths) for c in cols]
        if mode == "tree" and d[14] and cols and cols[0] in ("NAME", "KNAME"):
            siblings = [x for x in devs if x[14] == d[14]]
            cells[0] = ("└─" if d is siblings[-1] else "├─") + cells[0]
        rows.append(cells)
    if mode == "raw":
        lines = ([" ".join(cols)] if not noheader else []) + [" ".join(r) for r in rows]
        return R(out="\n".join(lines))
    widths = [max([len(c)] + [len(r[k]) for r in rows]) for k, c in enumerate(cols)]
    if "MAJ:MIN" in cols:
        k = cols.index("MAJ:MIN")
        widths[k] = max(widths[k], 7)

    def fmt(cells, header=False):
        parts = []
        for k, (c, v) in enumerate(zip(cols, cells)):
            last = k == len(cols) - 1
            if c == "MAJ:MIN" and not header:
                maj, mn = v.split(":")
                parts.append(f"{maj:>3}:{mn:<3}".ljust(widths[k]))
            elif c in _RIGHT:
                parts.append(v.rjust(widths[k]))
            else:
                parts.append(v if last else v.ljust(widths[k]))
        return " ".join(parts)
    lines = ([fmt(cols, True)] if not noheader else []) + [fmt(r) for r in rows]
    return R(out="\n".join(lines))


def _lsblk_json(devs, cols, as_bytes, paths):
    def obj(d):
        o = {}
        for c in cols:
            key = c.lower() if c != "MOUNTPOINTS" else "mountpoints"
            v = _cell(d, c, as_bytes, paths)
            if c in ("RM", "RO"):
                o[key] = v == "1"
            elif c in ("MOUNTPOINTS",):
                o[key] = [v or None]
            elif c == "SIZE" and as_bytes:
                o[key] = int(v)
            else:
                o[key] = v or None
        return o
    tops = []
    for d in devs:
        if d[14] is None:
            o = obj(d)
            kids = [obj(x) for x in devs if x[14] == d[0]]
            if kids:
                o["children"] = kids
            tops.append(o)
    # util-linux's own JSON layout: 3-space indent, "},{" between siblings [real]
    text = json.dumps({"blockdevices": tops}, indent=3)
    text = re.sub(r"\},\n\s+\{", "},{", text)
    text = re.sub(r'"mountpoints": \[\n(\s+)', lambda m: '"mountpoints": [\n' + m.group(1) + " ", text)
    return text


# ── sysctl / ulimit / uname ──────────────────────────────────────────────

def _sysctl_table(ctx):
    host = ctx.data("hostname").strip() or "ip-172-31-37-204"
    rel = ctx.data("uname_r").strip()
    t = {
        "kernel.hostname": host,
        "kernel.domainname": "(none)",
        "kernel.ostype": "Linux",
        "kernel.osrelease": rel,
        "kernel.version": ctx.data("proc_sys_kernel_version").strip(),
        "kernel.dmesg_restrict": "1",
        "kernel.kptr_restrict": "1",
        "kernel.perf_event_paranoid": "4",
        "kernel.randomize_va_space": "2",
        "kernel.unprivileged_bpf_disabled": "2",
        "kernel.unprivileged_userns_clone": "1",
        "kernel.yama.ptrace_scope": "1",
        "kernel.pid_max": "4194304",
        "kernel.panic": "0",
        "kernel.sysrq": "176",
        "kernel.core_pattern": "|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -- %E",
        "fs.suid_dumpable": "2",
        "fs.file-max": "9223372036854775807",
        "vm.swappiness": "60",
        "vm.overcommit_memory": "0",
        "vm.mmap_min_addr": "65536",
        "net.core.somaxconn": "4096",
        "net.ipv4.tcp_syncookies": "1",
        "net.ipv4.ip_forward": "0",
        "net.ipv4.ip_forward_update_priority": "1",
        "net.ipv4.ip_forward_use_pmtu": "0",
        "net.ipv4.icmp_echo_ignore_all": "0",
        "net.ipv4.ping_group_range": "0\t2147483647",
        "net.ipv4.ip_unprivileged_port_start": "1024",
    }  # [verify] values except those from the captures (ip_forward*, perf_event_paranoid, unprivileged_userns_clone)
    for dev in ("all", "default", IFACE, "lo"):
        t[f"net.ipv4.conf.{dev}.bc_forwarding"] = "0"
        t[f"net.ipv4.conf.{dev}.forwarding"] = "0"
        t[f"net.ipv4.conf.{dev}.mc_forwarding"] = "0"
    for dev in ("all", "default", IFACE, "lo"):
        t[f"net.ipv6.conf.{dev}.forwarding"] = "0"
        t[f"net.ipv6.conf.{dev}.mc_forwarding"] = "0"
    return dict(sorted(t.items()))


# Keys whose /proc/sys file is root-only (mode 0600): `sysctl -a` prints an
# error for each as a normal user. [verify]
_ROOT_ONLY_KEYS = ["fs.protected_fifos", "fs.protected_hardlinks", "fs.protected_regular",
                   "fs.protected_symlinks", "kernel.cad_pid", "kernel.usermodehelper.bset",
                   "kernel.usermodehelper.inheritable", "net.core.bpf_jit_harden",
                   "net.core.bpf_jit_kallsyms", "net.core.bpf_jit_limit",
                   "net.ipv4.tcp_fastopen_key", "vm.mmap_rnd_bits", "vm.mmap_rnd_compat_bits",
                   "vm.stat_refresh"]


@handler("sysctl")
def sysctl(argv, ctx, stdin):
    args = argv[1:]
    table = _sysctl_table(ctx)
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    keys = [a for a in args if not a.startswith("-")]
    values_only = "n" in flags
    if "a" in flags or "A" in flags or "X" in flags or "--all" in args:
        lines = [f"{k} = {v}" for k, v in table.items()]
        errs = [f"sysctl: permission denied on key '{k}'" for k in _ROOT_ONLY_KEYS]
        return R(out="\n".join(lines), err="\n".join(errs))
    out, errs = [], []
    for k in keys:
        if "=" in k or "w" in flags:
            name = k.split("=", 1)[0]
            errs.append(f"sysctl: permission denied on key \"{name}\", ignoring")  # [verify]
            continue
        name = k.replace("/", ".")
        if name in table:
            out.append(table[name] if values_only else f"{name} = {table[name]}")
        elif name in _ROOT_ONLY_KEYS:
            errs.append(f"sysctl: permission denied on key '{name}'")
        else:
            errs.append(f"sysctl: cannot stat /proc/sys/{name.replace('.', '/')}: No such file or directory")  # [real] format
    return R(out="\n".join(out), err="\n".join(errs), status=255 if errs else 0)


def _ulimits(ctx):
    mem_kb = int(re.search(r"MemTotal:\s+(\d+)", ctx.data("proc_meminfo")).group(1))
    nproc = mem_kb // 4 // 64  # [derived] kernel default: max_threads/2 = RAM pages/64
    memlock = mem_kb // 8      # [derived] 1/8 of RAM, as in the capture (8 GB -> 1015984)
    return [
        ("real-time non-blocking time  (microseconds, -R)", "R", "unlimited"),
        ("core file size              (blocks, -c)", "c", "0"),
        ("data seg size               (kbytes, -d)", "d", "unlimited"),
        ("scheduling priority                 (-e)", "e", "0"),
        ("file size                   (blocks, -f)", "f", "unlimited"),
        ("pending signals                     (-i)", "i", str(nproc)),
        ("max locked memory           (kbytes, -l)", "l", str(memlock)),
        ("max memory size             (kbytes, -m)", "m", "unlimited"),
        ("open files                          (-n)", "n", "1024"),
        ("pipe size                (512 bytes, -p)", "p", "8"),
        ("POSIX message queues         (bytes, -q)", "q", "819200"),
        ("real-time priority                  (-r)", "r", "0"),
        ("stack size                  (kbytes, -s)", "s", "8192"),
        ("cpu time                   (seconds, -t)", "t", "unlimited"),
        ("max user processes                  (-u)", "u", str(nproc)),
        ("virtual memory              (kbytes, -v)", "v", "unlimited"),
        ("file locks                          (-x)", "x", "unlimited"),
    ]  # [real] layout


@handler("ulimit")
def ulimit(argv, ctx, stdin):
    rows = _ulimits(ctx)
    by = {f: v for _l, f, v in rows}
    args = argv[1:]
    if not args:
        return R(out="unlimited")
    letters = "".join(a[1:] for a in args if a.startswith("-"))
    values = [a for a in args if not a.startswith("-")]
    if values:
        letter = letters[-1:] or "f"
        cur = by.get(letter)
        if cur is not None and values[0] != cur and (values[0] == "unlimited" or cur != "unlimited" and
                                                     values[0].isdigit() and int(values[0]) > int(cur)):
            return R(err=f"-bash: ulimit: {dict((f, l) for l, f, v in rows)[letter].split('(')[0].strip()}: "
                         "cannot modify limit: Operation not permitted", status=1)  # [verify]
        return R()
    if "a" in letters:
        return R(out="\n".join(f"{label} {v}" for label, _f, v in rows))
    for ch in letters.replace("H", "").replace("S", ""):
        if ch not in by:
            return R(err=f"-bash: ulimit: -{ch}: invalid option\nulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPT] [limit]",
                     status=2)
    out = [by[ch] for ch in letters.replace("H", "").replace("S", "")]
    return R(out="\n".join(out) if out else by["f"])


@handler("uname")
def uname(argv, ctx, stdin):
    parts = ctx.data("uname_a").split()
    # Linux host release #ver... x86_64 x86_64 x86_64 GNU/Linux
    s, n, r = parts[0], parts[1], parts[2]
    v = " ".join(parts[3:-4])
    m = p = i = parts[-4]
    o = parts[-1]
    long = {"--kernel-name": "s", "--nodename": "n", "--kernel-release": "r", "--kernel-version": "v",
            "--machine": "m", "--processor": "p", "--hardware-platform": "i", "--operating-system": "o",
            "--all": "a"}
    letters = ""
    for a in argv[1:]:
        if a in long:
            letters += long[a]
        elif a.startswith("--"):
            return usage_err("uname", f"unrecognized option '{a}'")
        elif a.startswith("-"):
            letters += a[1:]
        else:
            return usage_err("uname", f"extra operand '{a}'")
    bad = [c for c in letters if c not in "snrvmpioa"]
    if bad:
        return usage_err("uname", f"invalid option -- '{bad[0]}'")
    if not letters:
        letters = "s"
    vals = {"s": s, "n": n, "r": r, "v": v, "m": m, "p": p, "i": i, "o": o}
    if "a" in letters:
        return R(out=ctx.data("uname_a"))
    return R(out=" ".join(vals[c] for c in "snrvmpio" if c in letters))
