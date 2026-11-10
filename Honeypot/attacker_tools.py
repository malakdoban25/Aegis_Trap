"""
Tools attackers use after login that a stock Ubuntu 22.04 server has:
chattr/lsattr, ssh-keygen/ssh-keyscan/ssh-copy-id, chpasswd, screen, tmux,
setsid, dd, mkfifo/mknod, base32. (killall lives in state_manager next to
pkill, because it needs the process table.)

Nothing runs: keys are random bytes in the right wire format, `dd` only
writes VFS files, screen/tmux sessions are entries in a session table.
Markers: [real] seen on a real box, [derived] computed from persona facts,
[verify] still to be checked on a real 22.04 box.
"""

import base64
import hashlib
import os
import random
import re
import shlex
import struct
from datetime import datetime

import persona_clock
import shell_builtins
import text_filters
import text_tools
from sys_tools import (R, HANG_SENTINEL, LINE_SENTINEL, handler, usage_err, abspath, exists,
                       is_dir, write_file, can_write)

PASSWORD_SENTINEL = "\x00__PASSWORD__\x00"
HOSTNAME = "ip-172-31-37-204"
HOME = "/home/ubuntu"


def ask(ctx, text: str, then, hidden: bool = False) -> str:
    """Show `text` (ending in a prompt), read one line from the attacker and
    call then(answer) -> next terminal text. ssh_server reads the line."""
    ctx.vfs.pending_prompt = then
    return text + (PASSWORD_SENTINEL if hidden else LINE_SENTINEL)


def _text(res: R) -> str:
    return "\n".join(x for x in (res.err, res.out) if x) + res.tail


def _expand_home(path: str) -> str:
    return HOME + path[1:] if path == "~" or path.startswith("~/") else path


# ── chattr / lsattr ──────────────────────────────────────────────────────

# e2fsprogs 1.46 flag order (lsattr prints 22 columns) [verify]
_FLAG_ORDER = "suSDiadAcEjItTeCxFNPVm"
_ROOT_ONLY_FLAGS = set("ia")           # CAP_LINUX_IMMUTABLE
_TMPFS = ("/run", "/dev/shm", "/proc", "/sys", "/dev")


def _attrs(vfs) -> dict:
    if not hasattr(vfs, "file_attrs"):
        vfs.file_attrs = {}
    return vfs.file_attrs


def _owner(ctx, full):
    found = ctx.vfs.lookup(full)
    if found is None or found[0] is None:
        return "root"
    parent, name, isdir = found
    in_home = full == HOME or full.startswith(HOME + "/")
    if isdir:
        return "ubuntu" if in_home else "root"
    # seeded files have no owner entry: home files are the user's (as ls -l shows)
    return parent.file_owners.get(name, ("ubuntu" if in_home else "root", ""))[0]


@handler("chattr")
def chattr(argv, ctx, stdin):
    args = argv[1:]
    mods, files = [], []
    for a in args:
        if re.fullmatch(r"[-+=][aAcCdDeijPsStTuFx]+", a) and not files:
            mods.append(a)
        elif a in ("-R", "-V", "-f") or (a.startswith("-") and a[1:].isalpha() and not mods):
            continue
        else:
            files.append(a)
    if not mods or not files:
        return R(err="Usage: chattr [-pRVf] [-+=aAcCdDeijPsStTuFx] [-v version] files...", status=1)  # [verify]
    errs = []
    table = _attrs(ctx.vfs)
    for f in files:
        full = abspath(ctx, f)
        if not exists(ctx, f) and not is_dir(ctx, f):
            errs.append(f"chattr: No such file or directory while trying to stat {f}")
            continue
        if full.startswith(_TMPFS):
            errs.append(f"chattr: Inappropriate ioctl for device while reading flags on {f}")
            continue
        old = set(table.get(full, "e"))
        cur = set(old)
        for m in mods:
            if m[0] == "=":
                cur = set(m[1:]) | {"e"}
            elif m[0] == "+":
                cur |= set(m[1:])
            else:
                cur -= set(m[1:]) - {"e"}
        # the kernel wants root only to CHANGE i or a; other flags need ownership
        changes_ia = (cur ^ old) & _ROOT_ONLY_FLAGS
        if not ctx.is_root and (_owner(ctx, full) != ctx.username or changes_ia):
            errs.append(f"chattr: Operation not permitted while setting flags on {f}")  # [real]
            continue
        table[full] = "".join(sorted(cur))
    return R(err="\n".join(errs), status=1 if errs else 0)


def _flag_string(flags: str) -> str:
    return "".join(c if c in flags else "-" for c in _FLAG_ORDER)


@handler("lsattr")
def lsattr(argv, ctx, stdin):
    show_all = any(a.startswith("-") and "a" in a for a in argv[1:])
    dirs_only = any(a.startswith("-") and "d" in a for a in argv[1:])
    targets = [a for a in argv[1:] if not a.startswith("-")]
    table = _attrs(ctx.vfs)
    out, errs = [], []

    def line(path, full):
        if full.startswith(_TMPFS):
            errs.append(f"lsattr: Inappropriate ioctl for device While reading flags on {path}")
            return
        content, err = ctx.fs.read(path)
        if err and "Is a directory" not in err and "No such file" not in err:
            errs.append(f"lsattr: {err} While reading flags on {path}")
            return
        out.append(f"{_flag_string(table.get(full, 'e'))} {path}")

    if not targets:
        targets, listing = ["."], True
    else:
        listing = False
    for t in targets:
        full = abspath(ctx, t)
        d = ctx.vfs._get_dir(full)
        if d is None and not exists(ctx, t):
            errs.append(f"lsattr: No such file or directory while trying to stat {t}")
            continue
        if d is not None and not dirs_only:
            if full == "/root" and not ctx.is_root:
                errs.append(f"lsattr: Permission denied While reading flags on {t}")
                continue
            names = sorted(set(d.files) | set(d.subdirs))
            if show_all:
                names = [".", ".."] + names
            for n in names:
                if n.startswith(".") and not show_all:
                    continue
                p = (t.rstrip("/") + "/" + n) if t != "/" else "/" + n
                line(p, full.rstrip("/") + "/" + n if n not in (".", "..") else full)
            if not listing and len(targets) > 1:
                pass
        else:
            line(t, full)
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


# ── ssh-keygen ───────────────────────────────────────────────────────────

def _ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _mpint(b: bytes) -> bytes:
    if b and b[0] & 0x80:
        b = b"\x00" + b
    return _ssh_string(b)


def _new_key(ktype: str, bits: int):
    """(public blob, ssh type name, display type) with random key material."""
    if ktype == "rsa":
        n = bytearray(os.urandom(bits // 8))
        n[0] |= 0x80
        n[-1] |= 1
        return _ssh_string(b"ssh-rsa") + _mpint(b"\x01\x00\x01") + _mpint(bytes(n)), "ssh-rsa", "RSA"
    if ktype == "ed25519":
        return _ssh_string(b"ssh-ed25519") + _ssh_string(os.urandom(32)), "ssh-ed25519", "ED25519"
    curve = {256: "nistp256", 384: "nistp384", 521: "nistp521"}[bits]
    plen = {256: 65, 384: 97, 521: 133}[bits]
    point = b"\x04" + os.urandom(plen - 1)
    name = f"ecdsa-sha2-{curve}"
    return _ssh_string(name.encode()) + _ssh_string(curve.encode()) + _ssh_string(point), name, "ECDSA"


def _private_pem(blob: bytes, comment: str, ktype: str, bits: int) -> str:
    body = (b"openssh-key-v1\x00" + _ssh_string(b"none") + _ssh_string(b"none") + _ssh_string(b"")
            + struct.pack(">I", 1) + _ssh_string(blob))
    secret = {"rsa": bits // 8 * 4 + 40, "ed25519": 120, "ecdsa": bits // 8 * 3 + 40}[ktype]
    body += _ssh_string(os.urandom(secret) + comment.encode())
    enc = base64.b64encode(body).decode()
    lines = [enc[k:k + 70] for k in range(0, len(enc), 70)]
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END OPENSSH PRIVATE KEY-----"


def fingerprint(blob: bytes, md5: bool = False) -> str:
    if md5:
        h = hashlib.md5(blob).hexdigest()
        return "MD5:" + ":".join(h[k:k + 2] for k in range(0, 32, 2))
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def randomart(blob: bytes, title: str) -> str:
    """OpenSSH's "drunken bishop" picture of the SHA256 fingerprint."""
    fx, fy = 17, 9
    aug = " .o+=*BOX@%&#/^SE"
    length = len(aug) - 1
    field = [[0] * fy for _ in range(fx)]
    x, y = fx // 2, fy // 2
    for byte in hashlib.sha256(blob).digest():
        for _ in range(4):
            x += 1 if byte & 1 else -1
            y += 1 if byte & 2 else -1
            x = max(0, min(x, fx - 1))
            y = max(0, min(y, fy - 1))
            if field[x][y] < length - 2:
                field[x][y] += 1
            byte >>= 2
    field[fx // 2][fy // 2] = length - 1
    field[x][y] = length

    def border(t):
        left = (fx - len(t)) // 2
        return "+" + "-" * left + t + "-" * (fx - left - len(t)) + "+"
    rows = [border(title)]
    for r in range(fy):
        rows.append("|" + "".join(aug[min(field[c][r], length)] for c in range(fx)) + "|")
    rows.append(border("[SHA256]"))
    return "\n".join(rows)


def _parse_pub_line(line: str):
    parts = line.split()
    for k, p in enumerate(parts):
        if p.startswith(("ssh-", "ecdsa-")) and k + 1 < len(parts):
            try:
                blob = base64.b64decode(parts[k + 1] + "=" * (-len(parts[k + 1]) % 4), validate=True)
            except Exception:
                return None
            comment = " ".join(parts[k + 2:])
            return p, blob, comment
    return None


def _key_bits(ktype: str, blob: bytes) -> int:
    if ktype == "ssh-rsa":
        try:
            off = 0
            for _ in range(2):
                ln = struct.unpack(">I", blob[off:off + 4])[0]
                off += 4 + ln
            ln = struct.unpack(">I", blob[off:off + 4])[0]
            n = blob[off + 4:off + 4 + ln].lstrip(b"\x00")
            return len(n) * 8
        except Exception:
            return 2048
    if ktype == "ssh-ed25519":
        return 256
    m = re.search(r"nistp(\d+)", ktype)
    return int(m.group(1)) if m else 256


_DISPLAY = {"ssh-rsa": "RSA", "ssh-ed25519": "ED25519"}


@handler("ssh-keygen")
def ssh_keygen(argv, ctx, stdin):
    args = argv[1:]
    opts, i = {}, 0
    flags = set()
    while i < len(args):
        a = args[i]
        if a in ("-t", "-b", "-f", "-N", "-C", "-E", "-R", "-F", "-P", "-a", "-m", "-O", "-Z"):
            if i + 1 >= len(args):
                return R(err=f"ssh-keygen: option requires an argument -- {a[1]}", status=255)
            opts[a] = args[i + 1]
            i += 2
            continue
        if a.startswith("-") and len(a) > 1:
            flags.update(a[1:])
        i += 1
    if "l" in flags:
        return _keygen_list(ctx, opts.get("-f"), opts.get("-E") == "md5")
    if "y" in flags:
        path = _expand_home(opts.get("-f", HOME + "/.ssh/id_rsa"))
        pub, err = ctx.fs.read(path + ".pub")
        if err:
            return R(err=f"Load key \"{path}\": invalid format", status=255)  # [verify]
        return R(out=pub)
    if flags & set("RFpcAHDeiBk") or "-R" in opts or "-F" in opts:
        return R()    # [verify] known_hosts / conversion modes are not modelled
    ktype = opts.get("-t", "rsa").lower()
    if ktype not in ("rsa", "ed25519", "ecdsa", "dsa"):
        return R(err=f"unknown key type {opts.get('-t')}", status=255)  # [verify]
    if ktype == "dsa":
        ktype = "rsa"   # [verify] OpenSSH 8.9 still makes DSA keys
    bits = opts.get("-b")
    if ktype == "rsa":
        bits = int(bits) if bits and bits.isdigit() else 3072
        if bits < 1024:
            return R(err=f"Invalid RSA key length: minimum is 1024 bits", status=255)
        bits = min(bits, 16384)
    elif ktype == "ecdsa":
        bits = int(bits) if bits and bits.isdigit() else 256
        if bits not in (256, 384, 521):
            return R(err="Invalid ECDSA key length: valid lengths are 256, 384 or 521 bits", status=255)
    else:
        bits = 256
    comment = opts.get("-C", f"{ctx.username}@{HOSTNAME}")
    quiet = "q" in flags
    head = "" if quiet else f"Generating public/private {ktype} key pair.\n"
    default = f"{HOME if not ctx.is_root else '/root'}/.ssh/id_{ktype}"

    def finish(path, passphrase):
        return _keygen_write(ctx, path, ktype, bits, comment, quiet)

    def ask_pass(path):
        if "-N" in opts:
            return finish(path, opts["-N"])

        def first(p1):
            def second(p2):
                if p1 != p2:
                    return "Passphrases do not match.  Try again.\n" + ask_pass(path)
                return finish(path, p1)
            return ask(ctx, "Enter same passphrase again: ", second, hidden=True)
        return ask(ctx, "Enter passphrase (empty for no passphrase): ", first, hidden=True)

    def check_exists(path):
        if exists(ctx, path):
            def overwrite(ans):
                if ans.strip().lower().startswith("y"):
                    return ask_pass(path)
                return ""
            return ask(ctx, f"{path} already exists.\nOverwrite (y/n)? ", overwrite)
        return ask_pass(path)

    if "-f" in opts:
        text = check_exists(_expand_home(opts["-f"]))
        return R(out=head + text, status=255 if text.startswith("Saving key") else 0)

    def chosen(ans):
        return check_exists(_expand_home(ans.strip()) or default)
    return R(out=head + ask(ctx, f"Enter file in which to save the key ({default}): ", chosen))


def _keygen_write(ctx, path, ktype, bits, comment, quiet) -> str:
    blob, name, disp = _new_key(ktype, bits)
    pub = f"{name} {base64.b64encode(blob).decode()} {comment}"
    parent = path.rsplit("/", 1)[0] or "/"
    if not is_dir(ctx, parent):
        return f'Saving key "{path}" failed: No such file or directory'
    if not can_write(ctx, path):
        return f'Saving key "{path}" failed: Permission denied'
    write_file(ctx, path, _private_pem(blob, comment, ktype, bits))
    write_file(ctx, path + ".pub", pub)
    vfs = ctx.vfs
    found = vfs.lookup(abspath(ctx, path))
    if found and found[0] is not None:
        vfs.set_mode(found[0], found[1], False, 0o600)
    if quiet:
        return ""
    return (f"Your identification has been saved in {path}\n"
            f"Your public key has been saved in {path}.pub\n"
            "The key fingerprint is:\n"
            f"{fingerprint(blob)} {comment}\n"
            "The key's randomart image is:\n"
            + randomart(blob, f"[{disp} {bits}]"))


def _keygen_list(ctx, path, md5):
    if path is None:
        return R(err="ssh-keygen: -l requires -f", status=255)   # [verify]
    path = _expand_home(path)
    content, err = ctx.fs.read(path)
    if err and "No such file" in err:
        return R(err=f"ssh-keygen: {path}: No such file or directory", status=255)  # [verify]
    if err:
        return R(err=f"{path}: {err}", status=255)
    if content and content.startswith("-----BEGIN"):
        content, err = ctx.fs.read(path + ".pub")
        if err:
            return R(err=f"{path} is not a public key file.", status=255)
    out = []
    for ln in (content or "").split("\n"):
        parsed = _parse_pub_line(ln)
        if parsed:
            kt, blob, cmt = parsed
            disp = _DISPLAY.get(kt, "ECDSA" if kt.startswith("ecdsa") else kt)
            out.append(f"{_key_bits(kt, blob)} {fingerprint(blob, md5)} {cmt or 'no comment'} ({disp})")
    if not out:
        return R(err=f"{path} is not a public key file.", status=255)
    return R(out="\n".join(out))


@handler("ssh-keyscan")
def ssh_keyscan(argv, ctx, stdin):
    hosts = [a for a in argv[1:] if not a.startswith("-")]
    if not hosts:
        return R(err="usage: ssh-keyscan [-46cDHv] [-f file] [-p port] [-T timeout] [-t type]\n"
                     "\t\t   [host | addrlist namelist]", status=1)  # [verify]
    return R()   # [verify] no traffic leaves the honeypot: nothing answers


@handler("ssh-copy-id")
def ssh_copy_id(argv, ctx, stdin):
    target, i, args = None, 0, argv[1:]
    while i < len(args):
        if args[i] in ("-i", "-p", "-o", "-F", "-t"):
            i += 2
            continue
        if not args[i].startswith("-"):
            target = args[i]
            break
        i += 1
    if target is None:
        return R(err="Usage: /usr/bin/ssh-copy-id [-h|-?|-f|-n|-s] [-i [identity_file]] "
                     "[-p port] [-F alternative ssh_config file] [[-o <ssh -o options>] ...] "
                     "[user@]hostname", status=1)  # [verify]
    keys = [p for p in ("id_rsa.pub", "id_ecdsa.pub", "id_ed25519.pub")
            if exists(ctx, f"{HOME}/.ssh/{p}")]
    if not keys:
        return R(err="/usr/bin/ssh-copy-id: ERROR: No identities found", status=1)
    head = (f"/usr/bin/ssh-copy-id: INFO: Source of key(s) to be installed: \"{HOME}/.ssh/{keys[0]}\"\n"
            "/usr/bin/ssh-copy-id: INFO: attempting to log in with the new key(s), to filter out "
            "any that are already installed")
    # it then logs in with ssh, which waits on the (unreachable) host like `ssh` does
    rest = ctx.run("ssh " + shlex.quote(target))
    return R(err=head + ("\n" + rest if rest else ""), status=1, tail=HANG_SENTINEL)


# ── chpasswd ─────────────────────────────────────────────────────────────

@handler("chpasswd")
def chpasswd(argv, ctx, stdin):
    if stdin is None:
        return R(tail=HANG_SENTINEL, status=130)      # reads user:password lines
    if ctx.is_root:
        return R()
    errs = []
    for n, ln in enumerate(stdin.split("\n"), 1):
        if not ln.strip():
            continue
        user = ln.split(":", 1)[0]
        errs.append(f"chpasswd: (user {user}) pam_chauthtok() failed, error:\n"
                    "Authentication token manipulation error\n"
                    f"chpasswd: (line {n}, user {user}) password not changed")  # [verify]
    return R(err="\n".join(errs), status=1 if errs else 0)


# ── screen / tmux / setsid ───────────────────────────────────────────────

def _sessions(vfs, kind) -> list:
    attr = f"{kind}_sessions"
    if not hasattr(vfs, attr):
        setattr(vfs, attr, [])
    return getattr(vfs, attr)


def _now():
    return persona_clock.now()


@handler("screen")
def screen(argv, ctx, stdin):
    args = argv[1:]
    vfs = ctx.vfs
    table = _sessions(vfs, "screen")
    user = ctx.username
    sockdir = f"/run/screen/S-{user}"
    name, detach, cmd, action, i = None, False, [], None, 0
    while i < len(args):
        a = args[i]
        if a in ("-v", "-version", "--version"):
            return R(out="Screen version 4.09.00 (GNU) 30-Jan-22")   # [verify]
        if a in ("-ls", "-list", "-wipe"):
            action = "ls"
        elif a == "-X":
            action, cmd = "cmd", args[i + 1:]
            break
        elif a.startswith("-") and len(a) > 1:
            letters = a[1:]
            if "S" in letters and i + 1 < len(args):
                name = args[i + 1]
                i += 1
            if "r" in letters or "R" in letters or "x" in letters:
                action = "attach"
            if "d" in letters and "m" in letters:
                detach = True
            elif "m" in letters and "-d" in args:
                detach = True
        else:
            if action == "attach" and name is None:
                name = a
            else:
                cmd = args[i:]
                break
        i += 1
    if action == "ls":
        if not table:
            return R(out=f"No Sockets found in {sockdir}.\n", status=1)
        many = len(table) > 1
        lines = [f"There {'are screens' if many else 'is a screen'} on:"]
        for s in table:
            lines.append(f"\t{s['pid']}.{s['name']}\t({s['when'].strftime('%m/%d/%y %H:%M:%S')})"
                         f"\t({s['state']})")   # [verify] date format of screen 4.09
        lines.append(f"{len(table)} Socket{'s' if many else ''} in {sockdir}.")
        return R(out="\n".join(lines) + "\n", status=1)
    if action == "cmd":
        if "-S" in cmd and cmd.index("-S") + 1 < len(cmd):      # screen -X -S name quit
            k = cmd.index("-S")
            name, cmd = cmd[k + 1], cmd[:k] + cmd[k + 2:]
        match = [s for s in table if name is None or s["name"] == name or str(s["pid"]) == name
                 or f"{s['pid']}.{s['name']}" == name]
        if not match:
            return R(out="No screen session found.", status=1)
        if cmd and cmd[0] == "quit":
            vfs.screen_sessions = [s for s in table if s not in match]
        return R()
    if action == "attach":
        match = [s for s in table if name is None or name in (s["name"], f"{s['pid']}.{s['name']}")]
        if not match:
            return R(out=("There is no screen to be resumed matching " + name + "." if name
                          else "There is no screen to be resumed."), status=1)
        return R()   # [verify] the attached window is not drawn; the prompt continues
    pid = shell_builtins._next_pid(vfs)
    sess = {"pid": pid, "name": name or f"pts-0.{HOSTNAME}", "when": _now(),
            "state": "Detached" if detach else "Attached", "cmd": " ".join(cmd) or "bash"}
    if detach:
        table.append(sess)
        if cmd:
            ctx.run(" ".join(shlex.quote(c) for c in cmd))   # its output goes to the window
        return R()
    return R()       # interactive screen: a new shell window, same prompt here


def _tmux_dir(ctx):
    return f"/tmp/tmux-{0 if ctx.is_root else 1000}/default"


@handler("tmux")
def tmux(argv, ctx, stdin):
    args = argv[1:]
    vfs = ctx.vfs
    table = _sessions(vfs, "tmux")
    while args and args[0].startswith("-") and args[0] not in ("-V",):
        args = args[2:] if args[0] in ("-L", "-S", "-f", "-c") else args[1:]
    if args[:1] == ["-V"]:
        return R(out="tmux 3.2a")   # [real] Ubuntu 22.04 package
    sub = args[0] if args else "new-session"
    rest = args[1:]
    alias = {"new": "new-session", "ls": "list-sessions", "a": "attach-session", "at": "attach-session",
             "attach": "attach-session", "kill-ses": "kill-session", "send": "send-keys"}
    sub = alias.get(sub, sub)
    no_server = f"no server running on {_tmux_dir(ctx)}"

    def opt(flag):
        return rest[rest.index(flag) + 1] if flag in rest and rest.index(flag) + 1 < len(rest) else None
    if sub == "new-session":
        name = opt("-s") or str(len(table))
        if any(s["name"] == name for s in table):
            return R(err=f"duplicate session: {name}", status=1)
        skip = {opt(f) for f in ("-s", "-n", "-c", "-x", "-y") if opt(f)}
        cmd = [a for a in rest if not a.startswith("-") and a not in skip]
        table.append({"name": name, "when": _now(), "attached": "-d" not in rest,
                      "cmd": " ".join(cmd) or "bash"})
        if cmd:
            ctx.run(" ".join(shlex.quote(c) for c in cmd))
        return R()
    if sub == "list-sessions":
        if not table:
            return R(err=no_server, status=1)
        return R(out="\n".join(f"{s['name']}: 1 windows (created {s['when'].strftime('%a %b %d %H:%M:%S %Y').replace(' 0', '  ')})"
                               + (" (attached)" if s["attached"] else "") for s in table))  # [verify] day padding
    if sub in ("attach-session", "kill-session", "send-keys", "has-session"):
        if not table:
            return R(err=no_server if sub != "attach-session" else "no sessions", status=1)
        t = opt("-t")
        match = [s for s in table if t is None or s["name"] == t.split(":")[0]]
        if not match:
            return R(err=f"can't find session: {t}", status=1)
        if sub == "kill-session":
            vfs.tmux_sessions = [s for s in table if s not in match]
        if sub == "send-keys":
            keys = [a for a in rest if a not in ("-t", t) and a not in ("Enter", "C-m")]
            if keys:
                ctx.run(" ".join(keys))
        return R()
    if sub == "kill-server":
        if not table:
            return R(err=no_server, status=1)
        vfs.tmux_sessions = []
        return R()
    return R()      # [verify] other subcommands


@handler("setsid")
def setsid(argv, ctx, stdin):
    args = argv[1:]
    while args and args[0].startswith("-"):
        if args[0] in ("-V", "--version"):
            return R(out="setsid from util-linux 2.37.2")   # [real] 22.04 util-linux version
        args = args[1:]
    if not args:
        return R(err="setsid: no command specified\nTry 'setsid --help' for more information.",
                 status=1)  # [verify]
    out = ctx.run(" ".join(shlex.quote(a) for a in args))
    # setsid execs the program itself, so it reports a missing one  [verify] wording
    m = re.match(r"^-?bash: (?:line 1: )?(.+?): (No such file or directory|command not found|Permission denied)$", out)
    if m:
        why = "No such file or directory" if m.group(2) == "command not found" else m.group(2)
        return R(err=f"setsid: failed to execute {args[0]}: {why}", status=126 if "Permission" in why else 127)
    return R(out=out)


# ── dd ───────────────────────────────────────────────────────────────────

_SIZE = re.compile(r"^(\d+)([cwbkKMGT]?)(B|iB)?$")
_MULT = {"": 1, "c": 1, "w": 2, "b": 512, "k": 1024, "K": 1024, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
_MAX_STORE = 1 << 20         # bytes kept in a VFS file


def _human(n: float, si: bool) -> str:
    base = 1000 if si else 1024
    units = ["", "k" if si else "Ki", "M" if si else "Mi", "G" if si else "Gi", "T" if si else "Ti"]
    k = 0
    while n >= base and k < len(units) - 1:
        n /= base
        k += 1
    s = f"{n:.1f}" if n < 10 else f"{n:.0f}"
    return f"{s} {units[k]}B"


@handler("dd")
def dd(argv, ctx, stdin):
    ops = {}
    for a in argv[1:]:
        if "=" not in a:
            return R(err=f"dd: unrecognized operand '{a}'\nTry 'dd --help' for more information.", status=1)
        k, v = a.split("=", 1)
        ops[k] = v
    def size(key, default):
        v = ops.get(key)
        if v is None:
            return default
        m = _SIZE.match(v)
        if not m:
            raise ValueError(v)
        num, unit, suffix = int(m.group(1)), m.group(2), m.group(3)
        if suffix == "B" and unit:            # kB, MB: powers of 1000
            return num * 1000 ** ("KMGT".index(unit.upper()) + 1)
        return num * _MULT[unit]
    try:
        bs = size("bs", 512)
        count = size("count", None)
    except ValueError as e:
        return R(err=f"dd: invalid number: '{e.args[0]}'", status=1)
    src, dst = ops.get("if"), ops.get("of")
    # dd opens both files before copying: a refused output fails at once
    if dst and dst.startswith(("/dev/nvme", "/dev/mem", "/dev/loop")) and not ctx.is_root:
        return R(err=f"dd: failed to open '{dst}': Permission denied", status=1)
    data = None
    if src is None:
        if stdin is None:
            return R(tail=HANG_SENTINEL, status=130)
        data = stdin
    elif src in ("/dev/zero", "/dev/urandom", "/dev/random"):
        if count is None:
            return R(tail=HANG_SENTINEL, status=130)      # endless source
    elif src.startswith("/dev/nvme") or src.startswith("/dev/mem") or src.startswith("/dev/kmsg"):
        if not ctx.is_root:
            return R(err=f"dd: failed to open '{src}': Permission denied", status=1)
        if count is None:
            return R(tail=HANG_SENTINEL, status=130)
    else:
        content, err = ctx.fs.read(src)
        if err:
            return R(err=f"dd: failed to open '{src}': {err}", status=1)
        data = text_tools._as_file_text(content)
    if data is not None:
        total = len(data.encode()) if count is None else min(len(data.encode()), bs * count)
    else:
        total = bs * count
    full, part = divmod(total, bs)
    if dst is not None and dst != "/dev/null":
        if dst.startswith("/dev/nvme") and not ctx.is_root:
            return R(err=f"dd: failed to open '{dst}': Permission denied", status=1)
        if dst.startswith("/dev/") and dst not in ("/dev/stdout", "/dev/stderr"):
            if not exists(ctx, dst):
                return R(err=f"dd: failed to open '{dst}': Permission denied", status=1)
        else:
            content = data[:total] if data is not None else ("\0" * min(total, _MAX_STORE))
            e = write_file(ctx, dst, content)
            if e:
                return R(err=f"dd: failed to open '{dst}': {e}", status=1)
    # [derived] ~1.4 GB/s plus a small start-up cost, with a little jitter
    secs = total / 1.4e9 * random.uniform(0.9, 1.1) + random.uniform(0.00003, 0.00009)
    if total >= 1000:
        size_txt = f"{total} bytes ({_human(total, True)}, {_human(total, False)}) copied"
    else:
        size_txt = f"{total} byte{'s' if total != 1 else ''} copied"
    stats = (f"{full}+{1 if part else 0} records in\n{full}+{1 if part else 0} records out\n"
             f"{size_txt}, {secs:.6g} s, {_human(total / secs, True)}/s")  # [verify] float digits
    out = ""
    if dst is None and data is not None:
        out = data[:total]
    return R(out=out.rstrip("\n"), err=stats, err_last=True)


# ── mkfifo / mknod ───────────────────────────────────────────────────────

def _make_special(ctx, tool, path, kind_char):
    if exists(ctx, path) or is_dir(ctx, path):
        return (f"mkfifo: cannot create fifo '{path}': File exists" if tool == "mkfifo"
                else f"{tool}: {path}: File exists")
    parent = abspath(ctx, path).rsplit("/", 1)[0] or "/"
    if not is_dir(ctx, parent):
        return (f"mkfifo: cannot create fifo '{path}': No such file or directory" if tool == "mkfifo"
                else f"{tool}: {path}: No such file or directory")
    if not can_write(ctx, path):
        return (f"mkfifo: cannot create fifo '{path}': Permission denied" if tool == "mkfifo"
                else f"{tool}: {path}: Permission denied")
    write_file(ctx, path, "")
    found = ctx.vfs.lookup(abspath(ctx, path))
    if found and found[0] is not None:
        umask = getattr(ctx.vfs, "umask", 0o022)
        mode = 0o666 & ~umask
        perms = "".join(c if mode & b else "-" for c, b in zip("rwxrwxrwx", [256, 128, 64, 32, 16, 8, 4, 2, 1]))
        found[0].file_modes[found[1]] = kind_char + perms
    return None


@handler("mkfifo")
def mkfifo(argv, ctx, stdin):
    paths = [a for a in argv[1:] if not a.startswith("-")]
    if not paths:
        return usage_err("mkfifo", "missing operand")
    errs = [e for e in (_make_special(ctx, "mkfifo", p, "p") for p in paths) if e]
    return R(err="\n".join(errs), status=1 if errs else 0)


@handler("mknod")
def mknod(argv, ctx, stdin):
    args = [a for a in argv[1:] if not a.startswith("-")]
    if len(args) < 2:
        return usage_err("mknod", "missing operand" if len(args) < 1 else f"missing operand after '{args[0]}'")
    path, kind = args[0], args[1]
    if kind == "p":
        e = _make_special(ctx, "mknod", path, "p")
        return R(err=e or "", status=1 if e else 0)
    if kind in ("b", "c", "u"):
        if len(args) < 4:
            return usage_err("mknod", f"missing operand after '{args[-1]}'\nSpecial files require major and minor device numbers.")
        if not ctx.is_root:
            return R(err=f"mknod: {path}: Operation not permitted", status=1)
        e = _make_special(ctx, "mknod", path, "c" if kind != "b" else "b")
        return R(err=e or "", status=1 if e else 0)
    return usage_err("mknod", f"invalid device type '{kind}'")


# ── base32 ───────────────────────────────────────────────────────────────

@handler("base32", filter=True)
def base32(argv, ctx, stdin):
    decode, wrap, files = False, 76, []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("-d", "--decode"):
            decode = True
        elif a.startswith("-w"):
            v = a[2:] or (argv[i + 1] if i + 1 < len(argv) else "")
            if len(a) == 2:
                i += 1
            wrap = int(v) if v.isdigit() else 76
        elif a in ("-i", "--ignore-garbage"):
            pass
        elif a.startswith("-") and a != "-":
            return usage_err("base32", f"invalid option -- '{a[1:2]}'")
        else:
            files.append(a)
        i += 1
    if text_filters._waits(files, stdin):
        return text_filters._hang()
    inputs, errors = text_filters._gather("base32", files, stdin, ctx)
    if errors:
        return R(err=errors[0], status=1)
    data = inputs[0][1]
    if decode:
        clean = re.sub(r"\s", "", data)
        try:
            raw = base64.b32decode(clean + "=" * (-len(clean) % 8))
        except Exception:
            return R(err="base32: invalid input", status=1)
        return R(out=raw.decode("utf-8", "replace").rstrip("\n"))
    enc = base64.b32encode(data.encode("utf-8")).decode()
    if wrap:
        enc = "\n".join(enc[k:k + wrap] for k in range(0, len(enc), wrap))
    return R(out=enc)


# ── killall (psmisc) ─────────────────────────────────────────────────────

_KILLALL_LIST = ("HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT\n"
                 "CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL PWR SYS")  # [verify]


@handler("killall")
def killall(argv, ctx, stdin):
    procs = ctx.extra.get("procs")
    parse_signal = ctx.extra.get("parse_signal")
    kills_session = ctx.extra.get("signal_kills")
    if procs is None:
        return None
    args = argv[1:]
    sig, quiet, verbose, user, names, i = 15, False, False, None, [], 0
    while i < len(args):
        a = args[i]
        if a in ("-l", "--list"):
            return R(out=_KILLALL_LIST)
        if a in ("-V", "--version"):
            return R(err="killall (PSmisc) 23.4")   # [verify] 22.04 psmisc version
        if a in ("-s", "--signal") and i + 1 < len(args):
            sig = parse_signal(args[i + 1])
            if sig is None:
                return R(err=f"killall: {args[i + 1]}: unknown signal", status=1)
            i += 2
            continue
        if a in ("-u", "--user") and i + 1 < len(args):
            user = args[i + 1]
            i += 2
            continue
        if a.startswith("-") and len(a) > 1:
            spec = a[1:]
            bare = spec.upper()[3:] if spec.upper().startswith("SIG") else spec.upper()
            if spec.isdigit() or bare in _KILLALL_LIST.split():
                sig = parse_signal(spec)
                if sig is None:
                    return R(err=f"killall: {spec}: unknown signal", status=1)
            else:
                quiet = quiet or "q" in spec
                verbose = verbose or "v" in spec
        else:
            names.append(a)
        i += 1
    if not names and user is None:
        return R(err="Usage: killall [OPTION]... [--] NAME...\n"
                     "       killall -l, --list\n"
                     "       killall -V, --version", status=1)  # [verify] full usage text
    table = []
    for pid, owner, comm, cmdline in procs():
        if cmdline.startswith("["):
            continue
        prog = cmdline.split()[0].lstrip("-").rsplit("/", 1)[-1].rstrip(":")
        table.append((pid, owner, comm, prog))
    for job in getattr(ctx.vfs, "jobs", []):
        if job["state"] in ("Running", "Stopped"):
            words = [w for w in job["cmd"].split() if w not in ("nohup", "setsid") and "=" not in w]
            if words:
                prog = words[0].rsplit("/", 1)[-1]
                table.append((job["pid"], ctx.username, prog[:15], prog))
    errs, out, ended, any_killed = [], [], False, False
    for name in names or [None]:
        hits = [t for t in table if (name is None or name[:15] == t[2] or name == t[3])
                and (user is None or t[1] == user)]
        if not hits:
            if not quiet:
                errs.append(f"{name}: no process found")
            continue
        for pid, owner, comm, prog in hits:
            if owner != ctx.username and not ctx.is_root:
                if not quiet:
                    errs.append(f"{prog}({pid}): Operation not permitted")   # [real] psmisc format
                continue
            any_killed = True
            if verbose:
                out.append(f"Killed {prog}({pid}) with signal {sig}")
            if shell_builtins.signal_job(ctx.vfs, str(pid), sig)[0]:
                continue
            if kills_session(sig, pid) and pid in (538, 539):
                ended = True
    res = R(out="\n".join(out), err="\n".join(errs), status=0 if any_killed and not errs else 1)
    if ended:
        res.tail = shell_builtins.EXIT_SENTINEL
    return res
