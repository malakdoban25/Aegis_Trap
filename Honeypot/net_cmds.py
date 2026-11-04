"""
Simulated network clients: ping, dig, nslookup, host, ssh, scp and the wget
forms that state_manager's wget block leaves alone (no scheme, -O -, -i,
option errors). Nothing here opens a socket.

Name resolution is one function, resolve(), shared with curl's address
scheme (net_tools._fake_ip) so every tool shows the same address for a
host. Real answers captured for example.com/google.com are kept as fixed
records. Reachability follows the persona's VPC: loopback and the own
address answer, other hosts in 172.31.32.0/20 are "unreachable", other
private ranges are unrouted (silent), public hosts answer.

Every target is reported through ctx.log_net so it shows up as an IOC.
"""

import hashlib
import re
import shlex
from datetime import datetime

import net_tools
from sys_tools import R, HANG_SENTINEL, PERSONA_TZ, handler, exists

OWN_IP, HOSTNAME = "172.31.37.204", "ip-172-31-37-204"
RESOLVER = "127.0.0.53"  # persona /etc/resolv.conf (systemd-resolved stub)
PUBLIC_IP = "18.157.152.143"
_RESERVED = {"invalid", "test", "local", "localdomain", "example", "onion", "internal"}

# Real answers from the captures (example.com, google.com). [real]
_RECORDS = {
    "example.com": {
        "A": net_tools.KNOWN_A["example.com"],
        "AAAA": ["2606:4700::6812:1b78", "2606:4700::6812:1a78"],
        "MX": ["0 ."],
        "NS": ["hera.ns.cloudflare.com.", "elliott.ns.cloudflare.com."],
        "TXT": ['"v=spf1 -all"', '"_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"'],
        "SOA": ["elliott.ns.cloudflare.com. dns.cloudflare.com. 2397268091 10000 2400 604800 1800"],
    },
    "google.com": {"A": net_tools.KNOWN_A["google.com"]},
}


def _is_ip(s: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", s)) and all(int(x) < 256 for x in s.split("."))


def resolve(host: str):
    """A records for host: list of IPs, [] for NXDOMAIN, None for 'no such name' (single label)."""
    h = host.lower().rstrip(".")
    if _is_ip(h):
        return [h]
    if h in ("localhost", "ip6-localhost"):
        return ["127.0.0.1"]
    if h in (HOSTNAME, HOSTNAME + ".eu-central-1.compute.internal"):
        return [OWN_IP]
    m = re.fullmatch(r"ip-(\d+)-(\d+)-(\d+)-(\d+)\.eu-central-1\.compute\.internal", h)
    if m:
        return [".".join(m.groups())]
    if "." not in h or h.rsplit(".", 1)[-1] in _RESERVED:
        return []
    if h in _RECORDS and "A" in _RECORDS[h]:
        return list(_RECORDS[h]["A"])
    return [net_tools._fake_ip(h)]


def ptr(ip: str):
    if ip.startswith("127."):
        return "localhost."
    if ip == OWN_IP:
        return HOSTNAME + "."
    if ip.startswith("172.31."):
        return "ip-" + ip.replace(".", "-") + ".eu-central-1.compute.internal."
    return None


def _kind(ip: str) -> str:
    """loop | own | subnet | private | public"""
    if ip.startswith("127.") or ip == "0.0.0.0":
        return "loop"
    if ip == OWN_IP:
        return "own"
    a, b, c, _d = (int(x) for x in ip.split("."))
    if a == 172 and b == 31 and 32 <= c <= 47:
        return "subnet"
    if net_tools._is_private(ip) or a == 169 and b == 254 or a >= 224 or a == 0:
        return "private"
    return "public"


def _log(ctx, tool, **kw):
    if ctx.log_net:
        ev = {"tool": tool}
        ev.update(kw)
        ctx.log_net(ev)


def _h(s: str) -> int:
    return int(hashlib.md5(s.encode()).hexdigest()[:8], 16)


# ── ping ─────────────────────────────────────────────────────────────────

_PING_USAGE = ("\nUsage\n  ping [options] <destination>\n\nOptions:\n"
               "  <destination>      dns name or ip address\n"
               "  -a                 use audible ping\n  -A                 use adaptive ping\n"
               "  -B                 sticky source address\n"
               "  -c <count>         stop after <count> replies\n")  # [verify] head of iputils usage


@handler("ping", "ping4")
def ping(argv, ctx, stdin):
    args = argv[1:]
    count, interval, size, quiet, deadline = None, 1.0, 56, False, None
    target = None
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a in ("-c", "-i", "-s", "-W", "-w", "-t", "-I", "-l", "-p", "-Q", "-M") and nxt is None:
            return R(err=f"ping: option requires an argument -- '{a[1]}'" + _PING_USAGE, status=2)
        if a == "-c":
            if not nxt.isdigit() or int(nxt) == 0:
                return R(err=f"ping: invalid argument: '{nxt}': out of range: 1 <= value <= 9223372036854775807",
                         status=1)  # [verify]
            count, i = int(nxt), i + 1
        elif a == "-i":
            try:
                interval = float(nxt)
            except ValueError:
                return R(err=f"ping: bad timing interval: {nxt}", status=1)
            i += 1
        elif a == "-s":
            size, i = int(nxt) if nxt.isdigit() else 56, i + 1
        elif a in ("-W", "-w", "-t", "-I", "-l", "-p", "-Q", "-M"):
            if a == "-w" and nxt.isdigit():
                deadline = int(nxt)
            i += 1
        elif a == "-q":
            quiet = True
        elif a == "-f":
            host = next((x for x in args if not x.startswith("-")), "")
            ips = resolve(host) or [host]
            return R(out=f"PING {host} ({ips[0]}) {size}({size + 28}) bytes of data.",
                     err="ping: cannot flood; minimal interval allowed for user is 2ms", status=2,
                     err_last=True)  # [real]
        elif a.startswith("-") and len(a) > 1:
            if not all(c in "46nqvaADUdLRrbBOq" for c in a[1:]):
                return R(err=f"ping: invalid option -- '{a[1]}'" + _PING_USAGE, status=2)
        else:
            target = a
        i += 1
    if target is None:
        return R(err="ping: usage error: Destination address required", status=1)  # [verify]
    if interval < 0.002:
        return R(err="ping: cannot flood; minimal interval allowed for user is 2ms", status=2)  # [real]
    ips = resolve(target)
    if not ips:
        msg = "Name or service not known" if "." in target else "Temporary failure in name resolution"
        _log(ctx, "ping", host=target, resolved=None)
        return R(err=f"ping: {target}: {msg}", status=2)  # [verify]
    ip = ips[0]
    kind = _kind(ip)
    _log(ctx, "ping", host=target, ip=ip)
    name = target if not _is_ip(target) else ip
    head = f"PING {target} ({ip}) {size}({size + 28}) bytes of data."  # [real]
    if deadline and count is None:
        count = deadline
    n = count if count is not None else 5
    replies = []
    if kind in ("loop", "own"):
        ttl, base = 64, 0.02
    elif kind == "public":
        hv = _h(ip)
        ttl, base = (52, 57, 108, 112, 116, 117, 118, 244)[hv % 8], 0.9 + (hv % 4000) / 100.0
    else:
        ttl = base = None
    times = []
    if ttl is not None:
        for seq in range(1, n + 1):
            jitter = ((_h(f"{ip}:{seq}") % 1000) / 1000.0 - 0.5) * base * 0.12
            t = max(base + jitter, 0.010)
            times.append(t)
            ts = f"{t:.3f}" if t < 1 else f"{t:.2f}" if t < 10 else f"{t:.1f}"
            who = ip if _is_ip(target) or kind in ("loop", "own") else f"{name} ({ip})"
            replies.append(f"{size + 8} bytes from {who}: icmp_seq={seq} ttl={ttl} time={ts} ms")  # [real]
    elif kind == "subnet":
        replies = [f"From {OWN_IP} icmp_seq={seq} Destination Host Unreachable" for seq in range(1, n + 1)]
    if count is None:
        # runs until Ctrl+C
        return R(out="\n".join([head] + ([] if quiet else replies)), tail=HANG_SENTINEL, status=0)
    elapsed = int((count - 1) * interval * 1000 + (_h(ip) % 40 if count > 1 else 0))
    received = len(times)
    stats = [f"\n--- {target} ping statistics ---"]
    if kind == "subnet":
        stats.append(f"{count} packets transmitted, 0 received, +{count} errors, 100% packet loss, time {elapsed}ms")
    else:
        loss = 0 if received == count else 100
        stats.append(f"{count} packets transmitted, {received} received, {loss}% packet loss, time {elapsed}ms")
    if times:
        mn, mx, avg = min(times), max(times), sum(times) / len(times)
        mdev = (sum((t - avg) ** 2 for t in times) / len(times)) ** 0.5
        stats.append(f"rtt min/avg/max/mdev = {mn:.3f}/{avg:.3f}/{mx:.3f}/{mdev:.3f} ms")
    lines = [head] + ([] if quiet else replies) + stats
    return R(out="\n".join(lines), status=0 if received else 1)


# ── DNS: dig / nslookup / host ──────────────────────────────────────────

def _answers(name: str, rtype: str):
    """(status, [records]) for a query; records are value strings."""
    h = name.lower().rstrip(".")
    if rtype == "PTR" or re.fullmatch(r"[\d.]+\.in-addr\.arpa", h):
        ip = ".".join(reversed(h.replace(".in-addr.arpa", "").split("."))) if h.endswith("in-addr.arpa") else h
        p = ptr(ip)
        return ("NOERROR", [p]) if p else ("NXDOMAIN", [])
    a = resolve(h)
    if not a:
        return ("NXDOMAIN", [])
    if rtype == "A":
        return ("NOERROR", a)
    recs = _RECORDS.get(h, {})
    return ("NOERROR", recs.get(rtype, []))


def _rev_name(ip: str) -> str:
    return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"


_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME", "PTR", "ANY", "SRV", "CAA")


@handler("dig")
def dig(argv, ctx, stdin):
    args = argv[1:]
    short, rtype, name, server, reverse = False, "A", None, RESOLVER, False
    for i, a in enumerate(args):
        if a == "+short":
            short = True
        elif a.startswith("+"):
            continue
        elif a.startswith("@"):
            server = a[1:]
        elif a == "-x":
            reverse = True
        elif a.upper() in _TYPES:
            rtype = a.upper()
        elif args[i - 1:i] == ["-t"]:
            rtype = a.upper()
        elif a.startswith("-"):
            continue
        elif name is None:
            name = a
    if name is None:
        name, rtype = ".", "NS"
    if reverse:
        name, rtype = _rev_name(name), "PTR"
    _log(ctx, "dig", host=name, qtype=rtype, server=server)
    if server not in (RESOLVER, "127.0.0.53") and _is_ip(server) and _kind(server) != "public":
        return R(out=f";; communications error to {server}#53: timed out\n" * 2 +
                 f";; communications error to {server}#53: timed out\n\n"
                 f"; <<>> DiG 9.18.30-0ubuntu0.22.04.2-Ubuntu <<>> @{server} {name}\n"
                 ";; global options: +cmd\n;; no servers could be reached", status=9)  # [verify]
    status, recs = _answers(name, rtype)
    fq = name.rstrip(".") + "."
    if short:
        return R(out="\n".join(recs))
    ttl = 264 + _h(fq) % 30
    answer = [f"{fq}\t\t{ttl}\tIN\t{rtype}\t{r}" for r in recs]
    now = datetime.now(PERSONA_TZ).strftime("%a %b %d %H:%M:%S EET %Y")
    qid = _h(fq + rtype + now) % 65536
    lines = ["", f"; <<>> DiG 9.18.30-0ubuntu0.22.04.2-Ubuntu <<>> {' '.join(args)}",  # [verify] version
             ";; global options: +cmd", ";; Got answer:",
             f";; ->>HEADER<<- opcode: QUERY, status: {status}, id: {qid}",
             f";; flags: qr rd ra; QUERY: 1, ANSWER: {len(recs)}, AUTHORITY: 0, ADDITIONAL: 1", "",
             ";; OPT PSEUDOSECTION:", "; EDNS: version: 0, flags:; udp: 65494",
             ";; QUESTION SECTION:", f";{fq}\t\t\tIN\t{rtype}", ""]
    if answer:
        lines += [";; ANSWER SECTION:"] + answer + [""]
    lines += [f";; Query time: {1 + _h(fq) % 20} msec", f";; SERVER: {server}#53({server}) (UDP)",
              f";; WHEN: {now}", f";; MSG SIZE  rcvd: {40 + 16 * len(recs)}", ""]
    return R(out="\n".join(lines))


def _ns_head(server):
    return f"Server:\t\t{server}\nAddress:\t{server}#53\n"


@handler("nslookup")
def nslookup(argv, ctx, stdin):
    args = argv[1:]
    rtype, name, server, port, debug = "A", None, RESOLVER, 53, False
    for a in args:
        low = a.lower()
        if low.startswith(("-type=", "-query=", "-q=", "-ty=")):
            rtype = a.split("=", 1)[1].upper()
        elif low.startswith("-port="):
            port = int(a.split("=", 1)[1]) if a.split("=", 1)[1].isdigit() else 53
        elif low in ("-debug", "-d2"):
            debug = True
        elif a.startswith("-"):
            continue
        elif name is None:
            name = a
        else:
            server = a
    if name is None:
        return R(out="> ", tail=HANG_SENTINEL)  # interactive mode
    _log(ctx, "nslookup", host=name, qtype=rtype)
    if port != 53:
        return R(out=f";; communications error to {server}#{port}: connection refused\n" * 3 +
                 ";; no servers could be reached\n", status=1)  # [real]
    head = _ns_head(server)
    if _is_ip(name):
        p = ptr(name)
        rev = _rev_name(name)
        if p:
            return R(out=f"{rev}\tname = {p}\n" if rtype != "PTR"
                     else f"{head}\n{rev}\tname = {p}\n")  # [real]
        return R(out=f"** server can't find {rev}: NXDOMAIN\n", status=1)  # [verify]
    status, recs = _answers(name, rtype)
    if status == "NXDOMAIN":
        return R(out=f"{head}\n** server can't find {name}: NXDOMAIN\n", status=1)  # [verify]
    out = [head, "Non-authoritative answer:"]
    if rtype == "A":
        for r in recs:
            out += [f"Name:\t{name}", f"Address: {r}"]
        # nslookup also asks for AAAA records by default
        for r in _RECORDS.get(name.lower(), {}).get("AAAA", []):
            out += [f"Name:\t{name}", f"Address: {r}"]
    elif rtype == "AAAA":
        if not recs:
            out.append(f"*** Can't find {name}: No answer")
        for r in recs:
            out += [f"Name:\t{name}", f"Address: {r}"]
    elif rtype == "MX":
        out += [f"{name}\tmail exchanger = {r}" for r in recs]
    elif rtype == "NS":
        out += [f"{name}\tnameserver = {r}" for r in recs]
    elif rtype == "TXT":
        out += [f"{name}\ttext = {r}" for r in reversed(recs)]
    elif rtype == "SOA":
        for r in recs:
            o, m, se, rf, rt, ex, mi = r.split()
            out += [name, f"\torigin = {o.rstrip('.')}", f"\tmail addr = {m.rstrip('.')}", f"\tserial = {se}",
                    f"\trefresh = {rf}", f"\tretry = {rt}", f"\texpire = {ex}", f"\tminimum = {mi}"]
    if not recs and rtype not in ("A", "AAAA"):
        out.append(f"*** Can't find {name}: No answer")
    if rtype in ("MX", "NS", "TXT", "SOA") and recs:
        out += ["", "Authoritative answers can be found from:"]
    text = "\n".join(out) + "\n"
    if debug:
        text = head + "\n------------\n    QUESTIONS:\n\t" + f"{name}, type = {rtype}, class = IN\n" + \
            "    ANSWERS:\n" + "".join(f"    ->  {name}\n\tinternet address = {r}\n\tttl = 264\n" for r in recs) + \
            "    AUTHORITY RECORDS:\n    ADDITIONAL RECORDS:\n------------\n" + "\n".join(out[1:]) + "\n"  # [real] layout
    return R(out=text.rstrip("\n") + "\n")


@handler("host")
def host(argv, ctx, stdin):
    args = argv[1:]
    rtype, name = None, None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-t" and i + 1 < len(args):
            rtype = args[i + 1].upper()
            i += 1
        elif a.startswith("-"):
            pass
        elif name is None:
            name = a
        i += 1
    if name is None:
        return R(err="Usage: host [-aCdilrTvVw] [-c class] [-N ndots] [-t type] [-W time]\n"
                     "            [-R number] [-m flag] [-p port] hostname [server]", status=1)  # [verify]
    _log(ctx, "host", host=name, qtype=rtype or "A")
    if _is_ip(name):
        p = ptr(name)
        rev = _rev_name(name)
        if p:
            return R(out=f"{rev} domain name pointer {p}")  # [real]
        return R(out=f"Host {rev} not found: 3(NXDOMAIN)", status=1)  # [verify]
    status, a = _answers(name, "A")
    if status == "NXDOMAIN":
        return R(out=f"Host {name} not found: 3(NXDOMAIN)", status=1)  # [verify]
    recs = _RECORDS.get(name.lower(), {})
    fmt = {"A": "has address {}", "AAAA": "has IPv6 address {}", "MX": "mail is handled by {}",
           "NS": "name server {}", "TXT": "descriptive text {}", "SOA": "has SOA record {}"}
    if rtype:
        vals = a if rtype == "A" else recs.get(rtype, [])
        if rtype in ("A", "AAAA", "TXT") and rtype != "A":
            pass
        if not vals:
            return R(out=f"{name} has no {rtype} record", status=0)  # [verify]
        order = list(reversed(vals)) if rtype in ("A", "AAAA") and name.lower() in _RECORDS else vals
        if rtype == "TXT":
            order = vals
        return R(out="\n".join(f"{name} {fmt.get(rtype, rtype + ' record {}').format(v)}" for v in order))
    out = [f"{name} has address {v}" for v in a]
    out += [f"{name} has IPv6 address {v}" for v in recs.get("AAAA", [])]
    out += [f"{name} mail is handled by {v}" for v in recs.get("MX", [])]
    return R(out="\n".join(out))  # [real] order for example.com


# ── ssh / scp ────────────────────────────────────────────────────────────

_SSH_USAGE = """usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]
           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]
           [-E log_file] [-e escape_char] [-F configfile] [-I pkcs11]
           [-i identity_file] [-J [user@]host[:port]] [-L address]
           [-l login_name] [-m mac_spec] [-O ctl_cmd] [-o option] [-p port]
           [-Q query_option] [-R address] [-S ctl_path] [-W host:port]
           [-w local_tun[:remote_tun]] destination [command [argument ...]]"""  # [real]
_SCP_USAGE = """usage: scp [-346ABCOpqRrsTv] [-c cipher] [-D sftp_server_path] [-F ssh_config]
           [-i identity_file] [-J destination] [-l limit]
           [-o ssh_option] [-P port] [-S program] source ... target"""  # [real]
_SSH_ARG_OPTS = set("BbcDEeFIiJLlmOoPpQRSWw")


def _ssh_parse(args, scp=False):
    opts, pos, idents = {}, [], []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                c = a[j]
                if c in _SSH_ARG_OPTS:
                    val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else None)
                    if not a[j + 1:]:
                        i += 1
                    if val is None:
                        return None
                    if c == "i":
                        idents.append(val)
                    opts.setdefault(c, []).append(val)
                    break
                opts.setdefault(c, []).append(True)
                j += 1
        else:
            pos.append(a)
        i += 1
    return opts, pos, idents


def _ident_warnings(ctx, idents):
    out = []
    for f in idents:
        if not exists(ctx, f):
            shown = f.replace("~", "/home/ubuntu", 1) if f.startswith("~") else f
            out.append(f"Warning: Identity file {shown} not accessible: No such file or directory.")  # [real]
    return out


def _connect(ctx, tool, host, port, opts):
    """Outcome of an SSH connection attempt: (stderr_lines, hang)."""
    ips = resolve(host)
    if not ips:
        msg = "Name or service not known" if "." in host else "Temporary failure in name resolution"
        return [f"ssh: Could not resolve hostname {host}: {msg}"], False  # [verify]
    ip = ips[0]
    kind = _kind(ip)
    _log(ctx, tool, host=host, ip=ip, port=port)
    if kind in ("loop", "own"):
        if port != 22:
            return [f"ssh: connect to host {host} port {port}: Connection refused"], False
        no_check = any("StrictHostKeyChecking=no" in str(o) or "StrictHostKeyChecking no" in str(o)
                       for o in opts.get("o", []))
        if no_check:
            return [f"Warning: Permanently added '{host}' (ED25519) to the list of known hosts.",
                    f"{opts.get('l', ['ubuntu'])[0]}@{host}: Permission denied (publickey)."], False  # [verify]
        return ["Host key verification failed."], False  # [real]
    if kind == "subnet":
        return [f"ssh: connect to host {host} port {port}: No route to host"], False
    if any(str(o).replace(" ", "=").startswith("ConnectTimeout=") for o in opts.get("o", [])):
        return [f"ssh: connect to host {host} port {port}: Connection timed out"], False
    # unrouted private ranges and public hosts: connect() waits until Ctrl+C
    return [], True


@handler("ssh")
def ssh(argv, ctx, stdin):
    parsed = _ssh_parse(argv[1:])
    if parsed is None or not parsed[1]:
        return R(err=_SSH_USAGE, status=255)
    opts, pos, idents = parsed
    dest = pos[0]
    user, _, host = dest.rpartition("@")
    port = int(opts["p"][-1]) if "p" in opts and str(opts["p"][-1]).isdigit() else 22
    warn = _ident_warnings(ctx, idents)
    errs, hang = _connect(ctx, "ssh", host, port, opts)
    res = R(err="\n".join(warn + errs), status=255 if errs else 0)
    if hang:
        res.tail = HANG_SENTINEL
    return res


@handler("scp")
def scp(argv, ctx, stdin):
    parsed = _ssh_parse(argv[1:], scp=True)
    if parsed is None or len(parsed[1]) < 2:
        return R(err=_SCP_USAGE, status=1)  # [real]
    opts, pos, idents = parsed
    remote = [p for p in pos if re.match(r"^([^/:]+@)?[^/:]+:", p)]
    if not remote:
        return R(out=ctx.run("cp " + ("-r " if "r" in opts else "") + " ".join(shlex.quote(p) for p in pos)))
    target = remote[0]
    host = target.split(":", 1)[0].rpartition("@")[2]
    port = int(opts["P"][-1]) if "P" in opts and str(opts["P"][-1]).isdigit() else 22
    upload = pos[-1] in remote
    warn = _ident_warnings(ctx, idents)
    errs, hang = _connect(ctx, "scp", host, port, opts)
    if ctx.log_net:
        ctx.log_net({"tool": "scp", "event": "upload" if upload else "download",
                     "sources": pos[:-1], "target": pos[-1]})
    if hang:
        return R(err="\n".join(warn), tail=HANG_SENTINEL)
    lines = warn + errs + (["lost connection"] if upload else [])  # [real]
    return R(err="\n".join(lines), status=255 if upload else 1)


# ── curl as a pipeline stage ────────────────────────────────────────────
# A single `curl …` line is answered by state_manager (tables, IMDS, then
# net_tools.curl). Inside a pipeline curl is a normal stage: its body flows
# into the next command and its progress meter goes to the terminal.

_CURL_QUIET = {"-s", "-S", "-sS", "-Ss", "-L", "--silent", "--location", "-sL", "-Ls", "-SL", "-LS",
               "-sSL", "-sLS"}


@handler("curl")
def curl_stage(argv, ctx, stdin):
    line = " ".join(shlex.quote(a) for a in argv)
    static = ctx.extra.get("static")
    if static is not None:
        # fixed captures (e.g. `curl -s ipinfo.io`) give the same body as the plain command
        text = static(line)
        if text is None:
            text = static(" ".join([argv[0]] + [a for a in argv[1:] if a not in _CURL_QUIET]))
        if text is not None:
            return R(out=text)
    r = net_tools.curl(line, vfs=ctx.vfs, username=ctx.username, public_ip=PUBLIC_IP,
                       on_request=ctx.log_net, pipe_out=ctx.extra.get("pipe_out", False), split=True)
    if r is None:
        return None
    if isinstance(r, str):
        hang = r.endswith(HANG_SENTINEL)
        m = re.search(r"curl: \((\d+)\)", r)
        return R(err=r.replace(HANG_SENTINEL, ""), tail=HANG_SENTINEL if hang else "",
                 status=int(m.group(1)) if m else (0 if hang else 2))
    err, out = r
    return R(out=out, err=err)


# ── wget (forms the main wget block does not cover) ─────────────────────

_WGET_TAIL = "Usage: wget [OPTION]... [URL]...\n\nTry `wget --help' for more options."  # [real]
_WGET_ARG = {"-O", "-o", "-a", "-P", "-U", "-t", "-T", "-w", "-e", "-i", "-B", "-Q", "-l", "-A", "-R", "-D", "-X", "-I"}
_DYNDNS = ("<html><head><title>Current IP Check</title></head><body>Current IP Address: "
           f"{PUBLIC_IP}</body></html>")  # [real]


@handler("wget")
def wget(argv, ctx, stdin):
    args = argv[1:]
    urls, out_doc, quiet, infile = [], None, False, None
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            known_val = {"output-document", "user-agent", "header", "input-file", "directory-prefix",
                         "method", "body-data", "post-data", "tries", "timeout", "output-file"}
            known_flag = {"quiet", "no-check-certificate", "no-verbose", "continue", "recursive",
                          "spider", "server-response", "no-clobber", "mirror", "background",
                          "content-disposition", "inet4-only", "no-cache", "debug", "verbose"}
            if name in known_val:
                if not eq:
                    if i + 1 >= len(args):
                        return R(err=f"wget: option '--{name}' requires an argument\n{_WGET_TAIL}", status=2)
                    val = args[i + 1]
                    i += 1
                if name == "output-document":
                    out_doc = val
                elif name == "input-file":
                    infile = val
            elif name in known_flag:
                quiet = quiet or name == "quiet"
            else:
                return R(err=f"wget: unrecognized option '{a}'\n{_WGET_TAIL}", status=2)  # [real]
        elif a.startswith("-") and len(a) > 1:
            j = 1
            while j < len(a):
                c = "-" + a[j]
                if c in _WGET_ARG:
                    val = a[j + 1:] or (args[i + 1] if i + 1 < len(args) else None)
                    if val is None:
                        return R(err=f"wget: option requires an argument -- '{a[j]}'\n{_WGET_TAIL}", status=2)  # [real]
                    if not a[j + 1:]:
                        i += 1
                    if c == "-O":
                        out_doc = val
                    elif c == "-i":
                        infile = val
                    break
                if a[j] == "q":
                    quiet = True
                j += 1
        else:
            urls.append(a)
        i += 1
    if infile is not None:
        text, e = ctx.fs.read(infile)
        found = [u for u in (text or "").split() if re.match(r"^(https?|ftp)://", u)]
        if not found:
            return R(err=(f"{infile}: {e}\n" if e else "") + f"No URLs found in {infile}.", status=1)  # [real]
        urls.extend(found)
    if not urls:
        return R(err=f"wget: missing URL\n{_WGET_TAIL}", status=1)  # [real]
    url = urls[0]
    if not re.match(r"^[a-zA-Z][\w+.-]*://", url):
        url = "http://" + url
    if out_doc != "-":
        # file downloads are answered by state_manager's wget block (it needs a scheme)
        rebuilt = ["wget"] + [a for a in args if a != urls[0]] + [url]
        return R(out=ctx.run(" ".join(shlex.quote(x) for x in rebuilt)))
    host = re.match(r"^\w+://([^/:?#]+)", url).group(1).lower()
    path = url.split(host, 1)[1] if host in url else "/"
    _log(ctx, "wget", url=url, host=host, output="-")
    ips = resolve(host)
    if not ips:
        return R(err="" if quiet else f"--{_ts()}--  {url}\nResolving {host} ({host})... failed: "
                 "Name or service not known.\nwget: unable to resolve host address ‘" + host + "’",
                 status=4)  # [verify]
    kind = _kind(ips[0])
    if kind in ("loop", "own"):
        return R(err="" if quiet else f"--{_ts()}--  {url}\nConnecting to {host} ({host})|{ips[0]}|:80... "
                 "failed: Connection refused.", status=4)
    if kind != "public":
        return R(err="" if quiet else f"--{_ts()}--  {url}\nConnecting to {host} ({host})|{ips[0]}|:80... ",
                 tail=HANG_SENTINEL)
    hp = (host + path).rstrip("/")
    body = PUBLIC_IP if hp in net_tools._IP_ECHO else _DYNDNS if host == "checkip.dyndns.org" else ""
    if quiet:
        return R(out=body)
    err = (f"--{_ts()}--  {url}\nResolving {host} ({host})... {', '.join(ips)}\n"
           f"Connecting to {host} ({host})|{ips[0]}|:80... connected.\n"
           "HTTP request sent, awaiting response... 200 OK\n"
           f"Length: {len(body)} [text/plain]\nSaving to: ‘STDOUT’\n")  # [verify]
    return R(out=body, err=err)


def _ts():
    return datetime.now(PERSONA_TZ).strftime("%Y-%m-%d %H:%M:%S")
