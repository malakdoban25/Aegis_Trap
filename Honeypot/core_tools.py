"""
coreutils and other one-liners a stock Ubuntu 22.04 server answers, run on
the session's VFS (Batch C, 2026-11-11).

coreutils 8.32: basename, dirname, readlink, realpath, tac, nl, paste, fold,
expr, tty, logname, od, cksum, b2sum, split, shuf, yes, truncate, mktemp,
comm, join, factor, numfmt, sync, nice, sleep, install, chgrp, du.
util-linux 2.37.2: rev, more, renice, whereis. bsdextrautils: column,
hexdump. libc-bin: getconf, locale. procps: pwdx, vmstat, watch. psmisc:
fuser. Also less, xxd (vim-common), strings (binutils), lsof -p, timeout.

Nothing runs: files are VFS entries, processes are the persona table
(state_manager._PROCS), waiting is a marker the shell loop honours.
Markers: [real] seen on a real box, [derived] computed from persona facts,
[verify] still to be checked on a real 22.04 box.
"""

import hashlib
import math
import random
import re
import shlex
import string
import zlib

import persona_clock
import text_filters
import text_tools
from sys_tools import (R, HANG_SENTINEL, handler, usage_err, abspath, exists, is_dir,
                       write_file, can_write, as_file, chomp)

HOME = "/home/ubuntu"
HOSTNAME = "ip-172-31-37-204"
TTY = "/dev/pts/0"
SCREEN_ROWS = 24                      # assumed terminal height for pagers
MAX_WAIT = 3600                       # longest wait the shell loop honours
_SHELL_PID = 539


# ── shared helpers ───────────────────────────────────────────────────────

def add_wait(ctx, seconds: float) -> None:
    """Make the terminal stay busy for `seconds` after this line's output
    (ssh_server reads vfs.wait_seconds; Ctrl+C ends the wait early)."""
    vfs = ctx.vfs
    vfs.wait_seconds = min(getattr(vfs, "wait_seconds", 0.0) + seconds, MAX_WAIT)


def _gather(tool, files, stdin, ctx, fmt="{tool}: {f}: {e}"):
    return text_filters._gather(tool, files, stdin, ctx, fmt)


def _bytes_of(name: str, text: str) -> bytes:
    """Bytes a file holds: VFS text keeps no final newline, the disk does."""
    if name == "-":
        return text.encode("utf-8", "replace")
    return text_tools._as_file_text(text).encode("utf-8", "replace")


def _lines_of(text: str) -> list:
    if not text:
        return []
    text = text[:-1] if text.endswith("\n") else text
    return text.split("\n")


def _split_opts(argv, with_arg=""):
    """Simple getopt: returns (opts dict char->value/True, operands) or raises ValueError(char)."""
    opts, ops, i = {}, [], 1
    while i < len(argv):
        a = argv[i]
        if a == "--":
            ops.extend(argv[i + 1:])
            break
        if a.startswith("--") or not a.startswith("-") or a == "-":
            ops.append(a)
            i += 1
            continue
        j = 1
        while j < len(a):
            c = a[j]
            if c in with_arg:
                val = a[j + 1:]
                if not val:
                    i += 1
                    if i >= len(argv):
                        raise ValueError("arg:" + c)
                    val = argv[i]
                opts[c] = val
                break
            opts[c] = True
            j += 1
        i += 1
    return opts, ops


def _bad_opt(tool, err):
    s = str(err)
    if s.startswith("arg:"):
        return usage_err(tool, f"option requires an argument -- '{s[4:]}'")
    return usage_err(tool, f"invalid option -- '{s}'")


def _long(argv, name):
    """Value of --name=VALUE or --name VALUE (removes it from argv)."""
    for i, a in enumerate(argv):
        if a.startswith(f"--{name}="):
            del argv[i]
            return a.split("=", 1)[1]
        if a == f"--{name}" and i + 1 < len(argv):
            v = argv[i + 1]
            del argv[i:i + 2]
            return v
    return None


# ── basename / dirname ───────────────────────────────────────────────────

def _base(path: str, suffix: str = "") -> str:
    if path and set(path) == {"/"}:
        return "/"
    b = path.rstrip("/").rsplit("/", 1)[-1]
    if suffix and b != suffix and b.endswith(suffix):
        b = b[:-len(suffix)]
    return b


@handler("basename")
def basename(argv, ctx, stdin):
    args = argv[1:]
    multi, suffix, zero, names = False, "", False, []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-a", "--multiple"):
            multi = True
        elif a in ("-z", "--zero"):
            zero = True
        elif a == "-s" and i + 1 < len(args):
            suffix, multi = args[i + 1], True
            i += 1
        elif a.startswith("--suffix="):
            suffix, multi = a.split("=", 1)[1], True
        elif a.startswith("-s") and len(a) > 2:
            suffix, multi = a[2:], True
        elif a.startswith("-") and len(a) > 1 and not names:
            return usage_err("basename", f"invalid option -- '{a[1]}'")
        else:
            names.append(a)
        i += 1
    if not names:
        return usage_err("basename", "missing operand")
    if not multi:
        if len(names) > 2:
            return usage_err("basename", f"extra operand '{names[2]}'")
        out = [_base(names[0], names[1] if len(names) == 2 else "")]
    else:
        out = [_base(n, suffix) for n in names]
    return R(out=("\0".join(out) + "\0") if zero else "\n".join(out))


def _dir(path: str) -> str:
    if "/" not in path:
        return "."
    stripped = path.rstrip("/")
    if not stripped:
        return "/"
    head = stripped.rsplit("/", 1)[0].rstrip("/")
    return head or "/"


@handler("dirname")
def dirname(argv, ctx, stdin):
    names = [a for a in argv[1:] if not (a.startswith("-") and len(a) > 1)]
    bad = [a for a in argv[1:] if a.startswith("-") and len(a) > 1 and a not in ("-z", "--zero")]
    if bad:
        return usage_err("dirname", f"invalid option -- '{bad[0][1]}'")
    if not names:
        return usage_err("dirname", "missing operand")
    return R(out="\n".join(_dir(n) for n in names))


# ── readlink / realpath ──────────────────────────────────────────────────

def _canon(ctx, path: str, mode: str):
    """Resolve symlinks component by component.
    mode 'e': every component must exist; 'f': all but the last;
    'm': none. Returns (path, None) or (None, errno)."""
    vfs = ctx.vfs
    full = abspath(ctx, path)
    parts = [p for p in full.split("/") if p]
    out, hops = [], 0
    while parts:
        p = parts.pop(0)
        if p == ".":
            continue
        if p == "..":
            if out:
                out.pop()
            continue
        cur = "/" + "/".join(out + [p])
        link = vfs.link_of(cur) if hasattr(vfs, "link_of") else None
        if link is not None:
            hops += 1
            if hops > 40:
                return None, "Too many levels of symbolic links"
            if link.startswith("/"):
                out = []
            parts = [x for x in link.split("/") if x] + parts
            continue
        last = not parts
        there = vfs.lookup(cur) is not None
        if not there:
            if mode == "e" or (mode == "f" and not last):
                return None, text_tools.ENOENT
        elif parts and vfs._get_dir(cur) is None and mode != "m":
            return None, "Not a directory"
        out.append(p)
    return "/" + "/".join(out), None


@handler("readlink")
def readlink(argv, ctx, stdin):
    mode, newline, verbose, names = None, True, False, []
    for a in argv[1:]:
        if a in ("-f", "--canonicalize"):
            mode = "f"
        elif a in ("-e", "--canonicalize-existing"):
            mode = "e"
        elif a in ("-m", "--canonicalize-missing"):
            mode = "m"
        elif a in ("-n", "--no-newline"):
            newline = False
        elif a in ("-v", "--verbose"):
            verbose = True
        elif a in ("-q", "-s", "--quiet", "--silent", "-z", "--zero"):
            pass
        elif a.startswith("-") and len(a) > 1 and set(a[1:]) <= set("femnvqsz"):
            for c in a[1:]:
                mode = c if c in "fem" else mode
                newline = newline and c != "n"
                verbose = verbose or c == "v"
        elif a.startswith("-") and len(a) > 1:
            return usage_err("readlink", f"invalid option -- '{a[1]}'")
        else:
            names.append(a)
    if not names:
        return usage_err("readlink", "missing operand")
    out, errs, status = [], [], 0
    for n in names:
        if mode:
            res, e = _canon(ctx, n, mode)
        else:
            res = ctx.vfs.link_of(abspath(ctx, n)) if hasattr(ctx.vfs, "link_of") else None
            e = None if res is not None else ("Invalid argument" if exists(ctx, n) or is_dir(ctx, n)
                                              else text_tools.ENOENT)
        if res is None:
            status = 1
            if verbose:
                errs.append(f"readlink: {n}: {e}")
            continue
        out.append(res)
    text = "\n".join(out)
    return R(out=text if newline or len(names) > 1 else text.rstrip("\n"), err="\n".join(errs),
             status=status)


@handler("realpath")
def realpath(argv, ctx, stdin):
    mode, names, quiet, strip = "f", [], False, False
    for a in argv[1:]:
        if a in ("-e", "--canonicalize-existing"):
            mode = "e"
        elif a in ("-m", "--canonicalize-missing"):
            mode = "m"
        elif a in ("-q", "--quiet"):
            quiet = True
        elif a in ("-s", "--strip", "--no-symlinks"):
            strip = True
        elif a.startswith("-") and len(a) > 1:
            return usage_err("realpath", f"invalid option -- '{a[1]}'")
        else:
            names.append(a)
    if not names:
        return usage_err("realpath", "missing operand")
    out, errs = [], []
    for n in names:
        if strip:
            out.append(abspath(ctx, n))
            continue
        res, e = _canon(ctx, n, mode)
        if res is None:
            if not quiet:
                errs.append(f"realpath: {n}: {e}")
            continue
        out.append(res)
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


# ── line filters: tac, rev, nl, paste, fold, comm, join, shuf ────────────

def _filter_inputs(tool, files, stdin, ctx):
    """(list of (name, text), first error R or None, waits?)"""
    if text_filters._waits(files, stdin):
        return None, None, True
    inputs, errors = _gather(tool, files, stdin, ctx)
    return inputs, errors, False


def _emit(out_lines, errors, status_if_err=1):
    return R(out="\n".join(out_lines), err="\n".join(errors), status=status_if_err if errors else 0)


@handler("tac", filter=True)
def tac(argv, ctx, stdin):
    files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
    inputs, errors, waits = _filter_inputs("tac", files, stdin, ctx)
    if waits:
        return text_filters._hang()
    out = []
    for _n, text in inputs:
        out.extend(reversed(_lines_of(text)))
    errors = [e.replace("tac: ", "tac: failed to open '", 1).replace(": No such", "' for reading: No such")
              .replace(": Permission", "' for reading: Permission") for e in errors]
    return _emit(out, errors)


@handler("rev", filter=True)
def rev(argv, ctx, stdin):
    files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
    inputs, errors, waits = _filter_inputs("rev", files, stdin, ctx,)
    if waits:
        return text_filters._hang()
    errors = [re.sub(r"^rev: (.*): (.*)$", r"rev: cannot open \1: \2", e) for e in errors]
    out = [ln[::-1] for _n, t in inputs for ln in _lines_of(t)]
    return _emit(out, errors)


@handler("nl", filter=True)
def nl(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="bnswvi")
    except ValueError as e:
        return _bad_opt("nl", e)
    style = opts.get("b", "t")
    fmt = opts.get("n", "rn")
    width = int(opts.get("w", 6)) if str(opts.get("w", 6)).isdigit() else 6
    sep = opts.get("s", "\t")
    num = int(opts.get("v", 1)) if str(opts.get("v", 1)).lstrip("-").isdigit() else 1
    step = int(opts.get("i", 1)) if str(opts.get("i", 1)).isdigit() else 1
    inputs, errors, waits = _filter_inputs("nl", files, stdin, ctx)
    if waits:
        return text_filters._hang()
    out = []
    for _n, text in inputs:
        for ln in _lines_of(text):
            numbered = style == "a" or (style == "t" and ln != "")
            if not numbered:
                out.append(" " * (width + len(sep)) + ln if ln else " " * (width + len(sep)))
                continue
            if fmt == "ln":
                n = f"{num:<{width}}"
            elif fmt == "rz":
                n = f"{num:0{width}}"
            else:
                n = f"{num:>{width}}"
            out.append(n + sep + ln)
            num += step
    # GNU nl prints whitespace-only for unnumbered blank lines  [verify]
    return _emit([o if o.strip() else o for o in out], errors)


@handler("paste", filter=True)
def paste(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="d")
    except ValueError as e:
        return _bad_opt("paste", e)
    delims = opts.get("d", "\t")
    delims = delims.replace("\\t", "\t").replace("\\n", "\n").replace("\\0", "") or ""
    serial = "s" in opts
    if not files:
        files = ["-"]
    inputs, errors, waits = _filter_inputs("paste", files, stdin, ctx)
    if waits:
        return text_filters._hang()
    if errors:
        return R(err=errors[0], status=1)
    cols = [_lines_of(t) for _n, t in inputs]

    def join(items):
        if not delims:
            return "".join(items)
        res = items[0] if items else ""
        for k, it in enumerate(items[1:]):
            res += delims[k % len(delims)] + it
        return res

    if serial:
        return R(out="\n".join(join(c) for c in cols))
    rows = max((len(c) for c in cols), default=0)
    return R(out="\n".join(join([c[r] if r < len(c) else "" for c in cols]) for r in range(rows)))


@handler("fold", filter=True)
def fold(argv, ctx, stdin):
    args = list(argv)
    width = 80
    for k, a in enumerate(args[1:], 1):
        if re.fullmatch(r"-\d+", a):
            width = int(a[1:])
            args[k] = "-b-"
    args = [a for a in args if a != "-b-"]
    try:
        opts, files = _split_opts(args, with_arg="w")
    except ValueError as e:
        return _bad_opt("fold", e)
    if "w" in opts:
        if not str(opts["w"]).isdigit() or int(opts["w"]) == 0:
            return R(err=f"fold: invalid number of columns: '{opts['w']}'", status=1)
        width = int(opts["w"])
    inputs, errors, waits = _filter_inputs("fold", files, stdin, ctx)
    if waits:
        return text_filters._hang()
    out = []
    for _n, text in inputs:
        for ln in _lines_of(text):
            while len(ln) > width:
                cut = width
                if "s" in opts:
                    sp = ln.rfind(" ", 0, width)
                    if sp != -1:
                        cut = sp + 1
                out.append(ln[:cut])
                ln = ln[cut:]
            out.append(ln)
    return _emit(out, errors)


@handler("comm")
def comm(argv, ctx, stdin):
    flags = set()
    files = []
    for a in argv[1:]:
        if re.fullmatch(r"-[123]+", a):
            flags |= set(a[1:])
        elif a.startswith("-") and a != "-":
            if a not in ("--nocheck-order", "--check-order"):
                return usage_err("comm", f"invalid option -- '{a[1]}'")
        else:
            files.append(a)
    if len(files) < 2:
        return usage_err("comm", "missing operand after '%s'" % files[0] if files else "missing operand")
    if len(files) > 2:
        return usage_err("comm", f"extra operand '{files[2]}'")
    if files.count("-") == 1 and stdin is None:
        return text_filters._hang()
    inputs, errors = _gather("comm", files, stdin, ctx)
    if errors:
        return R(err=errors[0], status=1)
    a, b = _lines_of(inputs[0][1]), _lines_of(inputs[1][1])
    i = j = 0
    out = []
    pre2 = "" if "1" in flags else "\t"
    pre3 = pre2 + ("" if "2" in flags else "\t")
    while i < len(a) or j < len(b):
        if j >= len(b) or (i < len(a) and a[i].encode() < b[j].encode()):
            if "1" not in flags:
                out.append(a[i])
            i += 1
        elif i >= len(a) or b[j].encode() < a[i].encode():
            if "2" not in flags:
                out.append(pre2 + b[j])
            j += 1
        else:
            if "3" not in flags:
                out.append(pre3 + a[i])
            i += 1
            j += 1
    return R(out="\n".join(out))


@handler("join")
def join(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="t12jaeo")
    except ValueError as e:
        return _bad_opt("join", e)
    if len(files) < 2:
        return usage_err("join", "missing operand" if not files else f"missing operand after '{files[0]}'")
    sep = opts.get("t")
    f1 = int(opts.get("1", opts.get("j", 1))) - 1
    f2 = int(opts.get("2", opts.get("j", 1))) - 1
    inputs, errors = _gather("join", files[:2], stdin, ctx)
    if errors:
        return R(err=errors[0], status=1)

    def fields(line):
        return line.split(sep) if sep else line.split()

    right = {}
    for ln in _lines_of(inputs[1][1]):
        fs = fields(ln)
        if len(fs) > f2:
            right.setdefault(fs[f2], []).append(fs)
    out = []
    joiner = sep if sep else " "
    for ln in _lines_of(inputs[0][1]):
        fs = fields(ln)
        if len(fs) <= f1:
            continue
        key = fs[f1]
        for other in right.get(key, []):
            rest = fs[:f1] + fs[f1 + 1:] + other[:f2] + other[f2 + 1:]
            out.append(joiner.join([key] + rest))
    return R(out="\n".join(out))


@handler("shuf", filter=True)
def shuf(argv, ctx, stdin):
    try:
        opts, ops = _split_opts(argv, with_arg="nio")
    except ValueError as e:
        return _bad_opt("shuf", e)
    rng = random.Random()
    if "i" in opts:
        m = re.fullmatch(r"(\d+)-(\d+)", str(opts["i"]))
        if not m or int(m.group(1)) > int(m.group(2)) + 1:
            return R(err=f"shuf: invalid input range: '{opts['i']}'", status=1)
        items = [str(x) for x in range(int(m.group(1)), int(m.group(2)) + 1)]
    elif "e" in opts:
        items = list(ops)
    else:
        inputs, errors, waits = _filter_inputs("shuf", ops[:1], stdin, ctx)
        if waits:
            return text_filters._hang()
        if errors:
            return R(err=errors[0], status=1)
        items = _lines_of(inputs[0][1])
    rng.shuffle(items)
    if "n" in opts:
        if not str(opts["n"]).isdigit():
            return R(err=f"shuf: invalid line count: '{opts['n']}'", status=1)
        items = items[:int(opts["n"])]
    return R(out="\n".join(items))


# ── yes / sleep / timeout ────────────────────────────────────────────────

@handler("yes")
def yes(argv, ctx, stdin):
    word = " ".join(a for a in argv[1:]) or "y"
    if ctx.extra.get("pipe_out"):
        # `yes | head -2`: the reader stops it; enough lines for any reader here
        return R(out="\n".join([word] * 2000))
    return R(out="\n".join([word] * 300), tail=HANG_SENTINEL, status=130)


_SUFFIX = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(tok: str):
    m = re.fullmatch(r"(\d+(?:\.\d*)?|\.\d+)([smhd]?)", tok)
    if not m:
        return None
    return float(m.group(1)) * _SUFFIX[m.group(2)]


@handler("sleep")
def sleep(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        return usage_err("sleep", "missing operand")
    total = 0.0
    for a in args:
        if a in ("infinity", "inf"):
            return R(tail=HANG_SENTINEL, status=130)
        if a.startswith("-") and not re.fullmatch(r"-\d.*", a):
            if a in ("--help", "--version"):
                return R(out="sleep (GNU coreutils) 8.32" if a == "--version" else "")
            return usage_err("sleep", f"invalid option -- '{a[1:2]}'")
        d = parse_duration(a)
        if d is None:
            return usage_err("sleep", f"invalid time interval '{a}'")
        total += d
    if total > MAX_WAIT:
        return R(tail=HANG_SENTINEL, status=130)
    add_wait(ctx, total)
    return R()


@handler("timeout")
def timeout(argv, ctx, stdin):
    args = argv[1:]
    sig_name, preserve = "TERM", False
    while args and args[0].startswith("-") and args[0] != "-":
        a = args[0]
        if a in ("-s", "--signal", "-k", "--kill-after") and len(args) > 1:
            if a in ("-s", "--signal"):
                sig_name = args[1]
            args = args[2:]
            continue
        if a in ("--preserve-status",):
            preserve = True
        elif a in ("--foreground", "-v", "--verbose"):
            pass
        elif a.startswith(("--signal=", "--kill-after=")):
            pass
        elif a.startswith("-s") or a.startswith("-k"):
            pass
        else:
            return usage_err("timeout", f"invalid option -- '{a[1:2]}'", 125)
        args = args[1:]
    if not args:
        return usage_err("timeout", "missing operand", 125)
    limit = parse_duration(args[0])
    if limit is None:
        return R(err=f"timeout: invalid time interval '{args[0]}'\n"
                     "Try 'timeout --help' for more information.", status=125)
    if len(args) < 2:
        return usage_err("timeout", f"missing operand after '{args[0]}'", 125)
    import state_manager as sm   # late import: ctx.run strips the hang marker we need
    from sys_tools import strip_sentinels
    before = getattr(ctx.vfs, "wait_seconds", 0.0)
    _snap, raw = sm.update_state_and_snapshot(
        " ".join(shlex.quote(a) for a in args[1:]), ctx.username, ctx.client_ip, ctx.client_port,
        vfs=ctx.vfs, _record_history=False, _in_chain=False)
    hung = HANG_SENTINEL in raw
    out = strip_sentinels(raw)
    status = ctx.vfs.last_status if hasattr(ctx.vfs, "last_status") else 0
    m = re.match(r"^-?bash: (?:line 1: )?(.+?): (No such file or directory|command not found|Permission denied)$", out)
    if m:
        why = "No such file or directory" if m.group(2) == "command not found" else m.group(2)
        return R(err=f"timeout: failed to run command '{args[1]}': {why}",
                 status=126 if "Permission" in why else 127)
    waited = getattr(ctx.vfs, "wait_seconds", 0.0) - before
    if limit and (hung or waited > limit):
        ctx.vfs.wait_seconds = before
        add_wait(ctx, limit)
        return R(out=out, status=(128 + 15 if preserve else 124) if sig_name.upper() in ("TERM", "SIGTERM", "15") else 124)
    if hung:                     # `timeout 0 cmd` disables the limit
        return R(out=out, tail=HANG_SENTINEL, status=130)
    return R(out=out, status=status)


# ── expr ─────────────────────────────────────────────────────────────────

class _ExprError(Exception):
    pass


def _is_int(v: str) -> bool:
    return bool(re.fullmatch(r"-?\d+", v))


def _expr_eval(tokens: list) -> str:
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take():
        t = peek()
        pos[0] += 1
        return t

    def primary():
        t = peek()
        if t is None:
            raise _ExprError("syntax error: missing argument after '%s'" % tokens[-1] if tokens else "missing operand")
        if t == "(":
            take()
            v = or_()
            if take() != ")":
                raise _ExprError("syntax error: expecting ')'")
            return v
        if t == "length":
            take()
            return str(len(primary()))
        if t == "substr":
            take()
            s, p, n = primary(), primary(), primary()
            if not (_is_int(p) and _is_int(n)):
                return ""
            p, n = int(p), int(n)
            return s[p - 1:p - 1 + n] if p >= 1 and n > 0 else ""
        if t == "index":
            take()
            s, chars = primary(), primary()
            idx = [s.find(c) for c in chars if c in s]
            return str(min(idx) + 1) if idx else "0"
        if t == "match":
            take()
            s, rx = primary(), primary()
            return _match(s, rx)
        if t == "+":
            take()
            return take() or ""
        return take()

    def colon():
        v = primary()
        while peek() == ":":
            take()
            v = _match(v, primary())
        return v

    def mul():
        v = colon()
        while peek() in ("*", "/", "%"):
            op = take()
            r = colon()
            if not (_is_int(v) and _is_int(r)):
                raise _ExprError("non-integer argument")
            a, b = int(v), int(r)
            if op != "*" and b == 0:
                raise _ExprError("division by zero")
            if op == "*":
                v = str(a * b)
            elif op == "/":
                v = str(int(a / b))
            else:
                v = str(a - b * int(a / b))
        return v

    def add():
        v = mul()
        while peek() in ("+", "-"):
            op = take()
            r = mul()
            if not (_is_int(v) and _is_int(r)):
                raise _ExprError("non-integer argument")
            v = str(int(v) + int(r) if op == "+" else int(v) - int(r))
        return v

    def cmp():
        v = add()
        while peek() in ("<", "<=", "=", "==", "!=", ">=", ">"):
            op = take()
            r = add()
            if _is_int(v) and _is_int(r):
                a, b = int(v), int(r)
            else:
                a, b = v, r
            res = {"<": a < b, "<=": a <= b, "=": a == b, "==": a == b, "!=": a != b,
                   ">=": a >= b, ">": a > b}[op]
            v = "1" if res else "0"
        return v

    def null(v):
        return v == "" or (_is_int(v) and int(v) == 0)

    def and_():
        v = cmp()
        while peek() == "&":
            take()
            r = cmp()
            v = "0" if null(v) or null(r) else v
        return v

    def or_():
        v = and_()
        while peek() == "|":
            take()
            r = and_()
            v = r if null(v) else v
            if null(v) and null(r):
                v = "0" if not (v == "" and r == "") else r
        return v

    result = or_()
    if pos[0] < len(tokens):
        raise _ExprError(f"syntax error: unexpected argument '{tokens[pos[0]]}'")
    return result


def _match(s: str, rx: str) -> str:
    # expr uses anchored basic regular expressions
    py = rx.replace("\\(", "\x01").replace("\\)", "\x02").replace("(", "\\(").replace(")", "\\)")
    py = py.replace("\x01", "(").replace("\x02", ")").replace("\\{", "{").replace("\\}", "}")
    try:
        m = re.match(py, s)
    except re.error:
        raise _ExprError("Invalid regular expression")
    if m is None:
        return "" if "(" in py else "0"
    if m.groups():
        return m.group(1) or ""
    return str(len(m.group(0)))


@handler("expr")
def expr(argv, ctx, stdin):
    tokens = argv[1:]
    if tokens and tokens[0] == "--":
        tokens = tokens[1:]
    if not tokens:
        return usage_err("expr", "missing operand", 2)
    try:
        v = _expr_eval(tokens)
    except _ExprError as e:
        return R(err=f"expr: {e}", status=2)
    return R(out=v, status=1 if v == "" or (_is_int(v) and int(v) == 0) else 0)


# ── factor / numfmt ──────────────────────────────────────────────────────

def _factors(n: int) -> list:
    out = []
    for p in (2, 3, 5):
        while n % p == 0:
            out.append(p)
            n //= p
    f, step = 7, [4, 2, 4, 2, 4, 6, 2, 6]
    k = 0
    while f * f <= n and f < 10_000_000:
        while n % f == 0:
            out.append(f)
            n //= f
        f += step[k % 8]
        k += 1
    if n > 1:
        out.append(n)
    return out


@handler("factor")
def factor(argv, ctx, stdin):
    nums = argv[1:]
    if not nums:
        if stdin is None:
            return text_filters._hang()
        nums = stdin.split()
    out, errs = [], []
    for s in nums:
        if not re.fullmatch(r"\+?\d+", s):
            errs.append(f"factor: '{s}' is not a valid positive integer")
            continue
        n = int(s)
        out.append(f"{n}:" + "".join(f" {p}" for p in (_factors(n) if n > 1 else [])))
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


_IEC = ["", "K", "M", "G", "T", "P", "E"]


def _fmt_scaled(v: float, base: int, suffix_i: bool) -> str:
    k = 0
    while abs(v) >= base and k < len(_IEC) - 1:
        v /= base
        k += 1
    if k == 0:
        return str(int(math.ceil(v))) if v == int(v) or v > 0 else str(int(v))
    unit = _IEC[k] + ("i" if suffix_i else "")
    if abs(v) < 10:
        v = math.ceil(v * 10) / 10
        if v >= 10:
            return f"{math.ceil(v):.0f}{unit}"
        return f"{v:.1f}{unit}"
    return f"{math.ceil(v):.0f}{unit}"


@handler("numfmt", filter=True)
def numfmt(argv, ctx, stdin):
    args = list(argv[1:])
    to, frm = None, None
    nums = []
    for a in args:
        if a.startswith("--to="):
            to = a.split("=", 1)[1]
        elif a.startswith("--from="):
            frm = a.split("=", 1)[1]
        elif a.startswith("--"):
            continue
        else:
            nums.append(a)
    if not nums:
        if stdin is None:
            return text_filters._hang()
        nums = _lines_of(stdin)
    out = []
    for s in nums:
        val = s.strip()
        m = re.fullmatch(r"(-?\d+(?:\.\d+)?)([KMGTPE]?)(i?)", val)
        if not m:
            return R(out="\n".join(out), err=f"numfmt: invalid number: '{s}'", status=2)
        n = float(m.group(1))
        if m.group(2):
            if frm is None:
                return R(out="\n".join(out), err=f"numfmt: rejecting suffix in input: '{s}' (consider using --from)",
                         status=2)
            base = 1000 if frm == "si" else 1024
            n *= base ** _IEC.index(m.group(2))
        if to in ("iec", "iec-i"):
            out.append(_fmt_scaled(n, 1024, to == "iec-i"))
        elif to == "si":
            out.append(_fmt_scaled(n, 1000, False))
        else:
            out.append(str(int(n)) if n == int(n) else str(n))
    return R(out="\n".join(out))


# ── tty / logname / getconf / locale ─────────────────────────────────────

@handler("tty")
def tty(argv, ctx, stdin):
    silent = any(a in ("-s", "--silent", "--quiet") for a in argv[1:])
    for a in argv[1:]:
        if a.startswith("-") and a not in ("-s", "--silent", "--quiet"):
            return usage_err("tty", f"invalid option -- '{a[1:2]}'", 2)
    if stdin is not None:
        return R(out="" if silent else "not a tty", status=1)
    return R(out="" if silent else TTY)


@handler("logname")
def logname(argv, ctx, stdin):
    if len(argv) > 1:
        return usage_err("logname", f"extra operand '{argv[1]}'")
    return R(out=ctx.username)


def _nproc(ctx) -> str:
    n = ctx.run("nproc").strip()
    return n if n.isdigit() else "2"


_GETCONF = {
    "LONG_BIT": "64", "WORD_BIT": "32", "PAGESIZE": "4096", "PAGE_SIZE": "4096",
    "CLK_TCK": "100", "ARG_MAX": "2097152", "CHILD_MAX": "7484", "HOST_NAME_MAX": "64",
    "LOGIN_NAME_MAX": "256", "LINE_MAX": "2048", "OPEN_MAX": "1024", "NGROUPS_MAX": "65536",
    "GNU_LIBC_VERSION": "glibc 2.35", "GNU_LIBPTHREAD_VERSION": "NPTL 2.35",
    "INT_MAX": "2147483647", "UINT_MAX": "4294967295", "CHAR_BIT": "8",
    "LEVEL1_DCACHE_LINESIZE": "64",
}  # [verify] CHILD_MAX (= ulimit -u) and the non-libc constants; glibc 2.35 is 22.04's
_GETCONF_PATH = {"PATH_MAX": "4096", "NAME_MAX": "255", "PIPE_BUF": "4096", "LINK_MAX": "65000"}


@handler("getconf")
def getconf(argv, ctx, stdin):
    args = [a for a in argv[1:] if a not in ("-v",)]
    if not args:
        return R(err="Usage: getconf [-v specification] variable_name [pathname]\n"
                     "       getconf -a [pathname]", status=1)   # [verify]
    if args[0] == "-a":
        return None   # full table not modelled
    name = args[0].lstrip("_") if args[0] in ("_NPROCESSORS_ONLN", "_NPROCESSORS_CONF") else args[0]
    if name in ("NPROCESSORS_ONLN", "NPROCESSORS_CONF"):
        return R(out=_nproc(ctx))
    if name in ("_PHYS_PAGES", "PHYS_PAGES", "_AVPHYS_PAGES", "AVPHYS_PAGES"):
        mem = ctx.run("free").splitlines()
        f = next((ln.split() for ln in mem if ln.startswith("Mem:")), None)
        kb = int(f[1]) if "AV" not in name else int(f[3])
        return R(out=str(kb // 4))
    if name in _GETCONF_PATH:
        if len(args) < 2:
            return R(err=f"getconf: Unrecognized variable `{args[0]}'", status=1)  # needs a path
        if not exists(ctx, args[1]) and not is_dir(ctx, args[1]):
            return R(err=f"getconf: {args[1]}: {text_tools.ENOENT}", status=1)
        return R(out=_GETCONF_PATH[name])
    if args[0] in _GETCONF:
        return R(out=_GETCONF[args[0]])
    return R(err=f"getconf: Unrecognized variable `{args[0]}'", status=1)


PERSONA_LANG = "C.UTF-8"     # Malak, 2026-11-11 (PERSONA_ISSUES 10.6)
_LC = ("LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY", "LC_MESSAGES",
       "LC_PAPER", "LC_NAME", "LC_ADDRESS", "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION")


@handler("locale")
def locale(argv, ctx, stdin):
    args = argv[1:]
    if not args:
        lines = [f"LANG={PERSONA_LANG}", "LANGUAGE="]
        lines += [f'{k}="{PERSONA_LANG}"' for k in _LC]
        lines.append("LC_ALL=")
        return R(out="\n".join(lines))   # [verify] glibc 2.35 layout
    if args[0] in ("-a", "--all-locales"):
        return R(out="C\nC.utf8\nPOSIX")   # [verify] stock image may also list en_US.utf8
    if args[0] in ("-m", "--charmaps"):
        return None
    if args[0] == "charmap" or args[-1] == "charmap":
        return R(out="UTF-8")
    if args[0].startswith("-"):
        return R(err=f"locale: invalid option -- '{args[0][1:2]}'\n"
                     "Try 'locale --help' or 'locale --usage' for more information.", status=64)  # [verify]
    return None


# ── checksums ────────────────────────────────────────────────────────────

def _crc_posix(data: bytes) -> int:
    crc = 0
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
            crc &= 0xFFFFFFFF
    n = len(data)
    while n:
        crc ^= (n & 0xFF) << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
            crc &= 0xFFFFFFFF
        n >>= 8
    return (~crc) & 0xFFFFFFFF


@handler("cksum", filter=True)
def cksum(argv, ctx, stdin):
    files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
    inputs, errors, waits = _filter_inputs("cksum", files, stdin, ctx)
    if waits:
        return text_filters._hang()
    out = []
    for name, text in inputs:
        data = _bytes_of(name, text)
        out.append(f"{_crc_posix(data)} {len(data)}" + ("" if name == "-" else f" {name}"))
    return _emit(out, errors)


@handler("b2sum", filter=True)
def b2sum(argv, ctx, stdin):
    files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
    if "-c" in argv or "--check" in argv:
        return None
    inputs, errors, waits = _filter_inputs("b2sum", files, stdin, ctx)
    if waits:
        return text_filters._hang()
    out = []
    for name, text in inputs:
        out.append(f"{hashlib.blake2b(_bytes_of(name, text)).hexdigest()}  {name}")
    return _emit(out, errors)


# ── od / hexdump / xxd / strings ─────────────────────────────────────────

def _read_bytes(tool, files, stdin, ctx):
    inputs, errors = _gather(tool, files, stdin, ctx)
    return b"".join(_bytes_of(n, t) for n, t in inputs), errors


_OD_ESC = {0: "\\0", 7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}


def _od_fields(chunk: bytes, kind: str, size: int) -> list:
    if kind == "c":
        out = []
        for b in chunk:
            if b in _OD_ESC:
                out.append(f"{_OD_ESC[b]:>4}")
            elif 32 <= b < 127:
                out.append(f"{chr(b):>4}")
            else:
                out.append(f" {b:03o}")
        return out
    pad = chunk + b"\0" * (-len(chunk) % size)
    vals = [int.from_bytes(pad[k:k + size], "little") for k in range(0, len(pad), size)]
    width = {"o": {1: 3, 2: 6, 4: 11, 8: 22}, "x": {1: 2, 2: 4, 4: 8, 8: 16},
             "u": {1: 3, 2: 5, 4: 10, 8: 20}, "d": {1: 4, 2: 6, 4: 11, 8: 20}}[kind][size]
    out = []
    for v in vals:
        if kind == "o":
            out.append(" " + f"{v:0{width}o}")
        elif kind == "x":
            out.append(" " + f"{v:0{width}x}")
        elif kind == "u":
            out.append(" " + f"{v:>{width}}")
        else:
            if v >= 1 << (8 * size - 1):
                v -= 1 << (8 * size)
            out.append(" " + f"{v:>{width}}")
    return out


@handler("od", filter=True)
def od(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="AtNjw")
    except ValueError as e:
        return _bad_opt("od", e)
    kind, size = "o", 2
    if "c" in opts:
        kind, size = "c", 1
    if "b" in opts:
        kind, size = "o", 1
    if "x" in opts:
        kind, size = "x", 2
    if "d" in opts:
        kind, size = "u", 2
    if "t" in opts:
        m = re.fullmatch(r"([acdoux])([1248]?)z?", str(opts["t"]))
        if not m:
            return R(err=f"od: invalid type string '{opts['t']}'", status=1)
        kind = "c" if m.group(1) in "ac" else m.group(1)
        size = 1 if kind == "c" else int(m.group(2) or 4)
    radix = opts.get("A", "o")
    if text_filters._waits(files, stdin):
        return text_filters._hang()
    data, errors = _read_bytes("od", files, stdin, ctx)
    skip = int(opts.get("j", 0)) if str(opts.get("j", "0")).isdigit() else 0
    data = data[skip:]
    if "N" in opts and str(opts["N"]).isdigit():
        data = data[:int(opts["N"])]
    width = 16

    def off(n):
        n += skip
        return {"o": f"{n:07o}", "d": f"{n:07d}", "x": f"{n:06x}", "n": ""}.get(radix, f"{n:07o}")

    out, prev, star = [], None, False
    for k in range(0, len(data), width):
        chunk = data[k:k + width]
        if chunk == prev and len(chunk) == width and "v" not in opts:
            if not star:
                out.append("*")
                star = True
            continue
        star, prev = False, chunk
        out.append(off(k) + "".join(_od_fields(chunk, kind, size)))
    if radix != "n":
        out.append(off(len(data)))
    return R(out="\n".join(out), err="\n".join(errors), status=1 if errors else 0)


def _printable(b: int) -> str:
    return chr(b) if 32 <= b < 127 else "."


@handler("hexdump", "hd", filter=True)
def hexdump(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="nseEf")
    except ValueError as e:
        return _bad_opt("hexdump", e)
    if "e" in opts or "f" in opts:
        return None      # format strings not modelled
    canonical = "C" in opts or argv[0] == "hd"
    if text_filters._waits(files, stdin):
        return text_filters._hang()
    data, errors = _read_bytes("hexdump", files, stdin, ctx)
    errors = [re.sub(r"^hexdump: (.*): (.*)$", r"hexdump: \1: \2", e) for e in errors]
    skip = int(opts.get("s", 0)) if str(opts.get("s", "0")).isdigit() else 0
    data = data[skip:]
    if str(opts.get("n", "")).isdigit():
        data = data[:int(opts["n"])]
    out, prev, star = [], None, False
    for k in range(0, len(data), 16):
        chunk = data[k:k + 16]
        if chunk == prev and len(chunk) == 16 and "v" not in opts:
            if not star:
                out.append("*")
                star = True
            continue
        star, prev = False, chunk
        if canonical:
            hx = " ".join(f"{b:02x}" for b in chunk[:8])
            if len(chunk) > 8:
                hx += "  " + " ".join(f"{b:02x}" for b in chunk[8:])
            out.append(f"{k + skip:08x}  {hx:<48}  |{''.join(_printable(b) for b in chunk)}|")
        else:
            pad = chunk + b"\0" * (len(chunk) % 2)
            words = " ".join(f"{int.from_bytes(pad[j:j + 2], 'little'):04x}" for j in range(0, len(pad), 2))
            out.append(f"{k + skip:07x} {words}")
    if data or not errors:
        out.append(f"{len(data) + skip:08x}" if canonical else f"{len(data) + skip:07x}")
    return R(out="\n".join(out), err="\n".join(errors), status=1 if errors else 0)


@handler("xxd", filter=True)
def xxd(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="lcsgo")
    except ValueError as e:
        return _bad_opt("xxd", e)
    if len(files) > 2:
        return R(err="xxd: too many arguments\nUse:\nxxd [options] [infile [outfile]]", status=1)  # [verify]
    outfile = files[1] if len(files) == 2 else None
    files = files[:1]
    if text_filters._waits(files, stdin):
        return text_filters._hang()
    if files and files[0] != "-":
        text, e = ctx.fs.read(files[0])
        if e:
            return R(err=f"xxd: {files[0]}: {e}", status=2)
        data = _bytes_of(files[0], text)
    else:
        data = (stdin or "").encode("utf-8", "replace")
    if "r" in opts:
        hexchars = re.sub(r"[^0-9a-fA-F]", "", data.decode("ascii", "replace")) if "p" in opts else \
            "".join(re.sub(r"[^0-9a-fA-F]", "", ln.split(":", 1)[-1].split("  ")[0])
                    for ln in data.decode("ascii", "replace").splitlines())
        raw = bytes.fromhex(hexchars[:len(hexchars) // 2 * 2])
        res = raw.decode("utf-8", "replace")
    else:
        seek = int(opts.get("s", 0)) if str(opts.get("s", "0")).isdigit() else 0
        data = data[seek:]
        if str(opts.get("l", "")).isdigit():
            data = data[:int(opts["l"])]
        upper = "u" in opts
        if "p" in opts:
            cols = int(opts["c"]) if str(opts.get("c", "")).isdigit() else 30
            cols = cols or 30
            hx = data.hex().upper() if upper else data.hex()
            res = "\n".join(hx[k:k + cols * 2] for k in range(0, len(hx), cols * 2))
        elif "i" in opts:
            return None
        else:
            cols = int(opts["c"]) if str(opts.get("c", "")).isdigit() else 16
            cols = cols or 16
            grp = int(opts["g"]) if str(opts.get("g", "")).isdigit() else 2
            grp = grp or cols
            width = cols * 2 + (math.ceil(cols / grp) - 1)
            lines = []
            for k in range(0, len(data), cols):
                chunk = data[k:k + cols]
                groups = [chunk[j:j + grp].hex() for j in range(0, len(chunk), grp)]
                hx = " ".join(groups)
                if upper:
                    hx = hx.upper()
                lines.append(f"{k + seek:08x}: {hx:<{width}}  {''.join(_printable(b) for b in chunk)}")
            res = "\n".join(lines)
    if outfile:
        e = write_file(ctx, outfile, as_file(res) if res else "")
        if e:
            return R(err=f"xxd: {outfile}: {e}", status=3)
        return R()
    return R(out=res)


@handler("strings", filter=True)
def strings(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="nt")
    except ValueError as e:
        return _bad_opt("strings", e)
    min_len = 4
    for a in argv[1:]:
        if re.fullmatch(r"-\d+", a):
            min_len = int(a[1:])
            files = [f for f in files if f != a]
    if str(opts.get("n", "")).isdigit():
        min_len = int(opts["n"])
    if text_filters._waits(files, stdin):
        return text_filters._hang()
    out, errs = [], []
    for f in files or ["-"]:
        if f == "-":
            data = (stdin or "").encode("utf-8", "replace")
        else:
            if is_dir(ctx, f):
                errs.append(f"strings: Warning: '{f}' is a directory")
                continue
            text, e = ctx.fs.read(f)
            if e:
                errs.append(f"strings: '{f}': {e}" if e != text_tools.ENOENT else f"strings: '{f}': No such file")
                continue
            data = _bytes_of(f, text)
        for m in re.finditer(rb"[\x20-\x7e\t]{%d,}" % min_len, data):
            out.append(m.group(0).decode("ascii"))
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


# ── column ───────────────────────────────────────────────────────────────

@handler("column", filter=True)
def column(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="sociN")
    except ValueError as e:
        return _bad_opt("column", e)
    if text_filters._waits(files, stdin):
        return text_filters._hang()
    inputs, errors = _gather("column", files, stdin, ctx, fmt="{tool}: cannot open {f}: {e}")
    if errors:
        return R(err=errors[0], status=1)
    lines = [ln for _n, t in inputs for ln in _lines_of(t) if ln.strip()]
    if "t" in opts:
        sep = opts.get("s")
        rows = [ln.split(sep) if isinstance(sep, str) else ln.split() for ln in lines]
        ncol = max((len(r) for r in rows), default=0)
        widths = [max((len(r[c]) for r in rows if c < len(r)), default=0) for c in range(ncol)]
        osep = opts.get("o", "  ") if isinstance(opts.get("o"), str) else "  "
        out = []
        for r in rows:
            cells = [r[c].ljust(widths[c]) if c < len(r) - 1 else r[c] for c in range(len(r))]
            out.append(osep.join(cells).rstrip())
        return R(out="\n".join(out))
    # fill columns first, like `ls`, in an 80-column terminal, tab-aligned
    if not lines:
        return R()
    w = (max(len(x) for x in lines) // 8 + 1) * 8
    per_row = max(80 // w, 1)
    nrows = math.ceil(len(lines) / per_row)
    out = []
    for r in range(nrows):
        cells = [lines[c * nrows + r] for c in range(per_row) if c * nrows + r < len(lines)]
        row = ""
        for k, cell in enumerate(cells):
            if k < len(cells) - 1:
                tabs = math.ceil((w - len(cell)) / 8)
                row += cell + "\t" * max(tabs, 1)
            else:
                row += cell
        out.append(row)
    return R(out="\n".join(out))


# ── cmp / diff ───────────────────────────────────────────────────────────

def _two_files(tool, files, stdin, ctx):
    if len(files) < 2:
        return None, R(err=f"{tool}: missing operand after '{files[0]}'\n"
                           f"Try '{tool} --help' for more information." if files else
                           f"{tool}: missing operand\nTry '{tool} --help' for more information.", status=2)
    texts = []
    for f in files[:2]:
        if f == "-":
            texts.append(stdin or "")
            continue
        if is_dir(ctx, f):
            return None, R(err=f"{tool}: {f}: Is a directory", status=2)
        t, e = ctx.fs.read(f)
        if e:
            return None, R(err=f"{tool}: {f}: {e}", status=2)
        texts.append(text_tools._as_file_text(t))
    return texts, None


@handler("cmp")
def cmp(argv, ctx, stdin):
    silent = any(a in ("-s", "--silent", "--quiet") for a in argv[1:])
    files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
    texts, err = _two_files("cmp", files, stdin, ctx)
    if err:
        return err
    a, b = texts[0].encode(), texts[1].encode()
    for k in range(min(len(a), len(b))):
        if a[k] != b[k]:
            if silent:
                return R(status=1)
            line = a[:k].count(b"\n") + 1
            return R(out=f"{files[0]} {files[1]} differ: byte {k + 1}, line {line}", status=1)
    if len(a) != len(b):
        short = files[0] if len(a) < len(b) else files[1]
        n = min(len(a), len(b))
        lines = (a if len(a) < len(b) else b).count(b"\n")
        if silent:
            return R(status=1)
        tail = f" after byte {n}, line {lines}" if n else " which is empty"
        return R(err=f"cmp: EOF on {short}{tail}", status=1)   # [verify] diffutils 3.8 wording
    return R()


def _rng(a, b):
    return f"{a + 1}" if b - a == 1 else (f"{a},{a}" if b == a else f"{a + 1},{b}")


@handler("diff")
def diff(argv, ctx, stdin):
    import difflib
    brief = any(a in ("-q", "--brief") for a in argv[1:])
    unified = None
    for a in argv[1:]:
        if a in ("-u", "--unified"):
            unified = 3
        elif re.fullmatch(r"-U\d+", a):
            unified = int(a[2:])
    if any(a in ("-r", "--recursive") for a in argv[1:]):
        return None
    files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
    texts, err = _two_files("diff", files, stdin, ctx)
    if err:
        return err
    if texts[0] == texts[1]:
        return R()
    if brief:
        return R(out=f"Files {files[0]} and {files[1]} differ", status=1)
    a, b = _lines_of(texts[0]), _lines_of(texts[1])
    if unified is not None:
        def stamp(f):
            if f == "-":
                return persona_clock.now().strftime("%Y-%m-%d %H:%M:%S.%f000 %z")
            return persona_clock.now().strftime("%Y-%m-%d %H:%M:%S.000000000 %z")   # [verify] file mtime
        body = list(difflib.unified_diff(a, b, n=unified, lineterm=""))[2:]
        return R(out="\n".join([f"--- {files[0]}\t{stamp(files[0])}", f"+++ {files[1]}\t{stamp(files[1])}"]
                               + body), status=1)
    out = []
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        if tag == "delete":
            out.append(f"{_rng(i1, i2)}d{j1}")
            out += [f"< {x}" for x in a[i1:i2]]
        elif tag == "insert":
            out.append(f"{i1}a{_rng(j1, j2)}")
            out += [f"> {x}" for x in b[j1:j2]]
        else:
            out.append(f"{_rng(i1, i2)}c{_rng(j1, j2)}")
            out += [f"< {x}" for x in a[i1:i2]] + ["---"] + [f"> {x}" for x in b[j1:j2]]
    return R(out="\n".join(out), status=1)


# ── split / truncate / mktemp / install / chgrp / sync ───────────────────

def _suffix(k: int, n: int, numeric: bool) -> str:
    if numeric:
        return f"{k:0{n}d}"
    s = ""
    for _ in range(n):
        s = string.ascii_lowercase[k % 26] + s
        k //= 26
    return s


_SIZE_RE = re.compile(r"^(\d+)([KMGTkmgt]?)(B|iB)?$")


def _size(tok: str):
    m = _SIZE_RE.match(tok)
    if not m:
        return None
    mult = {"": 1, "k": 1024, "K": 1024, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}[m.group(2)]
    if m.group(3) == "B":
        mult = {"": 1, "k": 1000, "K": 1000, "M": 10 ** 6, "G": 10 ** 9, "T": 10 ** 12}[m.group(2)]
    return int(m.group(1)) * mult


@handler("split")
def split(argv, ctx, stdin):
    try:
        opts, ops = _split_opts(argv, with_arg="lbna")
    except ValueError as e:
        return _bad_opt("split", e)
    src = ops[0] if ops else "-"
    prefix = ops[1] if len(ops) > 1 else "x"
    if src == "-" and stdin is None:
        return text_filters._hang()
    if src == "-":
        text = stdin or ""
    else:
        t, e = ctx.fs.read(src)
        if e:
            return R(err=f"split: cannot open '{src}' for reading: {e}", status=1)
        text = text_tools._as_file_text(t)
    numeric = "d" in opts
    slen = int(opts["a"]) if str(opts.get("a", "")).isdigit() else 2
    pieces = []
    if "b" in opts:
        n = _size(str(opts["b"]))
        if not n:
            return R(err=f"split: invalid number of bytes: '{opts['b']}'", status=1)
        pieces = [text[k:k + n] for k in range(0, len(text), n)]
    else:
        n = int(opts.get("l", 1000)) if str(opts.get("l", 1000)).isdigit() else 0
        if not n:
            return R(err=f"split: invalid number of lines: '{opts.get('l')}'", status=1)
        lines = text.splitlines(keepends=True)
        pieces = ["".join(lines[k:k + n]) for k in range(0, len(lines), n)]
    for k, p in enumerate(pieces):
        e = write_file(ctx, prefix + _suffix(k, slen, numeric), p)
        if e:
            return R(err=f"split: {prefix}{_suffix(k, slen, numeric)}: {e}", status=1)
    return R()


@handler("truncate")
def truncate(argv, ctx, stdin):
    try:
        opts, files = _split_opts(argv, with_arg="sr")
    except ValueError as e:
        return _bad_opt("truncate", e)
    args = list(argv)
    size = _long(args, "size") or opts.get("s")
    if size is None:
        return usage_err("truncate", "you must specify either '--size' or '--reference'")
    files = [f for f in files if not f.startswith("--size")]
    if not files:
        return usage_err("truncate", "missing file operand")
    m = re.fullmatch(r"([-+<>/%]?)(\d+[KMGTkmgt]?(?:B|iB)?)", str(size))
    if not m:
        return R(err=f"truncate: Invalid number: '{size}'", status=1)
    errs = []
    for f in files:
        if is_dir(ctx, f):
            errs.append(f"truncate: cannot open '{f}' for writing: Is a directory")
            continue
        there = exists(ctx, f)
        if not there and "c" in opts:
            continue
        old = ctx.fs.read(f)[0] if there else ""
        if old is None:
            old = ""
        cur = len(old)
        n = _size(m.group(2))
        op = m.group(1)
        new = {"": n, "+": cur + n, "-": max(cur - n, 0), "<": min(cur, n), ">": max(cur, n),
               "/": (cur // n) * n if n else cur, "%": math.ceil(cur / n) * n if n else cur}[op]
        new = min(new, 1 << 20)     # VFS keeps at most 1 MB per file
        content = old[:new] if new <= cur else old + "\0" * (new - cur)
        if not can_write(ctx, f):
            errs.append(f"truncate: cannot open '{f}' for writing: Permission denied")
            continue
        e = write_file(ctx, f, content)
        if e:
            errs.append(f"truncate: cannot open '{f}' for writing: {e}")
    return R(err="\n".join(errs), status=1 if errs else 0)


@handler("mktemp")
def mktemp(argv, ctx, stdin):
    try:
        opts, ops = _split_opts(argv, with_arg="p")
    except ValueError as e:
        return _bad_opt("mktemp", e)
    args = list(argv)
    tmpdir = _long(args, "tmpdir") or (opts["p"] if isinstance(opts.get("p"), str) else None)
    tmpl = ops[0] if ops else "tmp.XXXXXXXXXX"
    if "t" in opts or not ops or tmpdir:
        base = tmpdir or "/tmp"
        if "/" not in tmpl:
            tmpl = base.rstrip("/") + "/" + tmpl
    m = re.search(r"X{3,}$", tmpl.rsplit("/", 1)[-1])
    if not m:
        return R(err=f"mktemp: too few X's in template '{tmpl}'", status=1)
    n = len(m.group(0))
    rng = random.Random()
    name = tmpl[:-n] + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(n))
    if "u" in opts:
        return R(out=name)
    parent = abspath(ctx, name).rsplit("/", 1)[0] or "/"
    if not is_dir(ctx, parent):
        return R(err=f"mktemp: failed to create {'directory' if 'd' in opts else 'file'} via template "
                     f"'{tmpl}': No such file or directory", status=1)
    if not ctx.vfs.can_write_dir(parent, ctx.username):
        return R(err=f"mktemp: failed to create {'directory' if 'd' in opts else 'file'} via template "
                     f"'{tmpl}': Permission denied", status=1)
    if "d" in opts:
        ctx.vfs.do_mkdir([], [name], ctx.username)
        found = ctx.vfs.lookup(abspath(ctx, name))
        if found:
            ctx.vfs.set_mode(found[0], found[1], True, 0o700)
    else:
        write_file(ctx, name, "")
        found = ctx.vfs.lookup(abspath(ctx, name))
        if found:
            ctx.vfs.set_mode(found[0], found[1], False, 0o600)
    return R(out=name if name.startswith("/") or "/" in name else name)


def _user_groups(ctx) -> list:
    out = ctx.run("id -Gn").strip()
    return out.split() if out and "no such" not in out else [ctx.username]


@handler("install")
def install(argv, ctx, stdin):
    try:
        opts, ops = _split_opts(argv, with_arg="mogtS")
    except ValueError as e:
        return _bad_opt("install", e)
    mode = opts.get("m", "755")
    try:
        mode_i = int(str(mode), 8)
    except ValueError:
        return R(err=f"install: invalid mode '{mode}'", status=1)
    if not ops:
        return usage_err("install", "missing file operand")
    errs = []
    if "d" in opts:
        for d in ops:
            if is_dir(ctx, d):
                continue
            parent = abspath(ctx, d).rsplit("/", 1)[0] or "/"
            if not is_dir(ctx, parent):
                ctx.run("mkdir -p " + shlex.quote(parent))
            if not ctx.vfs.can_write_dir(abspath(ctx, d).rsplit("/", 1)[0] or "/", ctx.username):
                errs.append(f"install: cannot create directory '{d}': Permission denied")
                continue
            ctx.vfs.do_mkdir(["-p"], [d], ctx.username)
            found = ctx.vfs.lookup(abspath(ctx, d))
            if found:
                ctx.vfs.set_mode(found[0], found[1], True, mode_i)
        return R(err="\n".join(errs), status=1 if errs else 0)
    if len(ops) < 2:
        return usage_err("install", f"missing destination file operand after '{ops[0]}'")
    *srcs, dest = ops
    if len(srcs) > 1 and not is_dir(ctx, dest):
        return R(err=f"install: target '{dest}' is not a directory", status=1)
    for s in srcs:
        if is_dir(ctx, s):
            errs.append(f"install: omitting directory '{s}'")
            continue
        text, e = ctx.fs.read(s)
        if e:
            errs.append(f"install: cannot stat '{s}': {e}" if e == text_tools.ENOENT
                        else f"install: cannot open '{s}' for reading: {e}")
            continue
        target = dest.rstrip("/") + "/" + _base(s) if is_dir(ctx, dest) else dest
        if not can_write(ctx, target):
            errs.append(f"install: cannot create regular file '{target}': Permission denied")
            continue
        e = write_file(ctx, target, text)
        if e:
            errs.append(f"install: cannot create regular file '{target}': {e}")
            continue
        found = ctx.vfs.lookup(abspath(ctx, target))
        if found:
            ctx.vfs.set_mode(found[0], found[1], False, mode_i)
        if not ctx.is_root and ("o" in opts and opts["o"] != ctx.username or
                                "g" in opts and opts["g"] not in _user_groups(ctx)):
            errs.append(f"install: cannot change ownership of '{target}': Operation not permitted")
    return R(err="\n".join(errs), status=1 if errs else 0)


def _known_group(ctx, name: str) -> bool:
    text, _e = ctx.fs.read("/etc/group")
    return any(ln.split(":", 1)[0] == name for ln in (text or "").splitlines()) or name.isdigit()


@handler("chgrp")
def chgrp(argv, ctx, stdin):
    flags = [a for a in argv[1:] if a.startswith("-") and len(a) > 1]
    ops = [a for a in argv[1:] if not (a.startswith("-") and len(a) > 1)]
    quiet = any("f" in f for f in flags if not f.startswith("--"))
    verbose = any("v" in f for f in flags if not f.startswith("--"))
    if not ops:
        return usage_err("chgrp", "missing operand")
    if len(ops) < 2:
        return usage_err("chgrp", f"missing operand after '{ops[0]}'")
    group, files = ops[0], ops[1:]
    if not _known_group(ctx, group):
        return R(err=f"chgrp: invalid group: '{group}'", status=1)
    errs, out = [], []
    mine = ctx.is_root or group in _user_groups(ctx)
    for f in files:
        full = abspath(ctx, f)
        found = ctx.vfs.lookup(full)
        if found is None:
            errs.append(f"chgrp: cannot access '{f}': No such file or directory")
            continue
        parent, name, isdir = found
        owner = ctx.vfs.owner_of(parent, name, full, isdir) if parent is not None else "root"
        if not ctx.is_root and (owner != ctx.username and not (owner == "ubuntu") or not mine):
            if not quiet:
                errs.append(f"chgrp: changing group of '{f}': Operation not permitted")
            continue
        table = parent.subdir_owners if isdir else parent.file_owners
        table[name] = (owner, group)
        if verbose:
            out.append(f"changed group of '{f}' to {group}")
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


@handler("sync")
def sync(argv, ctx, stdin):
    for a in argv[1:]:
        if a.startswith("-") and a not in ("-d", "-f", "--data", "--file-system"):
            return usage_err("sync", f"invalid option -- '{a[1:2]}'")
        if not a.startswith("-") and not exists(ctx, a) and not is_dir(ctx, a):
            return R(err=f"sync: error opening '{a}': No such file or directory", status=1)
    return R()


# ── du ───────────────────────────────────────────────────────────────────

def _readable_dir(ctx, full: str) -> bool:
    if ctx.is_root:
        return True
    if full in ("/root", "/lost+found") or full.startswith("/root/"):
        return False
    return ctx.vfs._has_bit(full, ctx.username, "r") and ctx.vfs._has_bit(full, ctx.username, "x")


def _file_kb(content: str) -> int:
    n = len(content.encode("utf-8", "replace")) if content else 0
    return 0 if n == 0 else math.ceil(n / 4096) * 4


def _human_k(kb: int) -> str:
    n = kb * 1024
    if n < 1024:
        return str(n)
    for unit in "KMGT":
        n /= 1024
        if n < 1024 or unit == "T":
            if n < 10:
                v = math.ceil(n * 10) / 10
                return f"{v:.1f}{unit}" if v < 10 else f"{math.ceil(v)}{unit}"
            return f"{math.ceil(n)}{unit}"
    return str(kb)


@handler("du")
def du(argv, ctx, stdin):
    args = list(argv)
    depth = _long(args, "max-depth")
    for a in args[1:]:
        if a.startswith("--") and a.split("=", 1)[0] not in (
                "--summarize", "--human-readable", "--all", "--total", "--si", "--apparent-size",
                "--one-file-system", "--bytes", "--block-size", "--exclude", "--time", "--"):
            return usage_err("du", f"unrecognized option '{a}'")
    try:
        opts, ops = _split_opts(args, with_arg="dBt")
    except ValueError as e:
        return _bad_opt("du", e)
    bad = [c for c in opts if c not in "0abBcdDhHklLmPsStxX"]
    if bad:
        return usage_err("du", f"invalid option -- '{bad[0]}'")
    if "d" in opts:
        depth = opts["d"]
    if depth is not None and not str(depth).isdigit():
        return R(err=f"du: invalid maximum depth '{depth}'", status=1)
    depth = int(depth) if depth is not None else None
    if "s" in opts:
        depth = 0
    human = "h" in opts
    show_all = "a" in opts
    total = "c" in opts
    mb = "m" in opts
    out, errs = [], []

    def fmt(kb):
        if human:
            return _human_k(kb)
        if mb:
            return str(math.ceil(kb / 1024))
        return str(kb)

    def walk(full, shown, level):
        d = ctx.vfs._get_dir(full)
        size = 4
        if not _readable_dir(ctx, full):
            errs.append(f"du: cannot read directory '{shown}': Permission denied")
            if depth is None or level <= depth:
                out.append(f"{fmt(size)}\t{shown}")
            return size
        for name in sorted(d.files):
            sub = full.rstrip("/") + "/" + name
            kb = _file_kb(d.contents.get(name, ""))
            size += kb
            if show_all and (depth is None or level + 1 <= depth):
                out.append(f"{fmt(kb)}\t{shown.rstrip('/') + '/' + name if shown != '/' else '/' + name}")
        for name in sorted(d.subdirs):
            sub = full.rstrip("/") + "/" + name
            if sub in ("/proc", "/sys", "/dev", "/run"):
                continue
            sub_shown = (shown.rstrip("/") + "/" + name) if shown != "/" else "/" + name
            size += walk(sub, sub_shown, level + 1)
        if depth is None or level <= depth:
            out.append(f"{fmt(size)}\t{shown}")
        return size

    grand = 0
    for op in ops or ["."]:
        full = abspath(ctx, op)
        if ctx.vfs._get_dir(full) is not None:
            grand += walk(full, op, 0)
            continue
        found = ctx.vfs.lookup(full)
        if found is None:
            errs.append(f"du: cannot access '{op}': No such file or directory")
            continue
        text, e = ctx.fs.read(op)
        kb = _file_kb(text or "")
        grand += kb
        out.append(f"{fmt(kb)}\t{op}")
    if total:
        out.append(f"{fmt(grand)}\ttotal")
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0, err_last=False)


# ── pagers: less / more ──────────────────────────────────────────────────

def _pager_text(tool, files, stdin, ctx):
    """(text, error R)"""
    if not files:
        if stdin is None:
            return None, R(err="Missing filename (\"less --help\" for help)" if tool == "less" else
                           "Usage: more [options] <file>...", status=1)   # [verify]
        return stdin, None
    parts, errs = [], []
    for f in files:
        if is_dir(ctx, f):
            errs.append(f"{f} is a directory" if tool == "less" else f"\n*** {f}: directory ***\n")
            continue
        t, e = ctx.fs.read(f)
        if e:
            errs.append(f"{f}: {e}" if tool == "less" else f"more: cannot open {f}: {e}")
            continue
        if tool == "more" and len(files) > 1:
            parts.append("::::::::::::::\n" + f + "\n::::::::::::::\n" + text_tools._as_file_text(t))
        else:
            parts.append(text_tools._as_file_text(t))
    if not parts:
        return None, R(err="\n".join(errs), status=1 if tool == "less" else 0)
    return "".join(parts), (R(err="\n".join(errs)) if errs else None)


@handler("less", "more")
def pager(argv, ctx, stdin):
    tool = "more" if argv[0] == "more" else "less"
    files = [a for a in argv[1:] if not a.startswith(("-", "+"))]
    text, err = _pager_text(tool, files, stdin, ctx)
    if text is None:
        return err
    lines = _lines_of(text)
    prefix = (err.err + "\n") if err and err.err else ""
    if ctx.extra.get("pipe_out"):
        return R(out=prefix + "\n".join(lines))     # not a terminal: behaves like cat
    page = SCREEN_ROWS - 1
    if tool == "more":
        if len(lines) <= page:
            return R(out=prefix + "\n".join(lines))
        shown = sum(len(x) + 1 for x in lines[:page])
        pct = shown * 100 // max(len(text), 1)
        return R(out=prefix + "\n".join(lines[:page]) + f"\n--More--({pct}%)", tail=HANG_SENTINEL)
    if len(lines) <= page:
        body = lines + ["~"] * (page - len(lines) - 1) + ["(END)"]    # [verify] less 590 screen
    else:
        body = lines[:page] + [":" if files else ":"]
    return R(out=prefix + "\n".join(body), tail=HANG_SENTINEL)


# ── whereis ──────────────────────────────────────────────────────────────

_BIN_DIRS = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin")


@handler("whereis")
def whereis(argv, ctx, stdin):
    names = [a for a in argv[1:] if not a.startswith("-")]
    only_b = "-b" in argv
    if not names:
        return R(err="whereis: not enough arguments\nTry 'whereis --help' for more information.",
                 status=1)
    out = []
    for n in names:
        n = _base(n)
        hits = []
        for d in ("/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin"):
            if exists(ctx, f"{d}/{n}") and not is_dir(ctx, f"{d}/{n}"):
                hits.append(f"{d}/{n}")
                if not only_b:
                    sec = "8" if "sbin" in d else "1"
                    hits.append(f"/usr/share/man/man{sec}/{n}.{sec}.gz")   # [verify] man pages
                break
        out.append(f"{n}:" + "".join(" " + h for h in hits))
    return R(out="\n".join(out))


# ── processes: nice / renice / pwdx / fuser / lsof -p / vmstat / watch ──

def _procs(ctx) -> list:
    fn = ctx.extra.get("procs")
    return fn() if fn else []


def _proc(ctx, pid: int):
    return next((p for p in _procs(ctx) if p[0] == pid), None)


def _own(ctx, owner: str) -> bool:
    return ctx.is_root or owner == ctx.username


def _nice_of(ctx, pid: int) -> int:
    return getattr(ctx.vfs, "nice_values", {}).get(pid, 0)


@handler("nice")
def nice(argv, ctx, stdin):
    args = argv[1:]
    adj = 10
    if args and args[0] in ("-n", "--adjustment") and len(args) > 1:
        try:
            adj = int(args[1])
        except ValueError:
            return R(err=f"nice: invalid adjustment '{args[1]}'", status=125)
        args = args[2:]
    elif args and args[0].startswith("--adjustment="):
        adj = int(args[0].split("=", 1)[1]) if args[0].split("=", 1)[1].lstrip("-").isdigit() else 10
        args = args[1:]
    elif args and re.fullmatch(r"-n?-?\d+", args[0]):
        adj = int(args[0].lstrip("-n") if not args[0].startswith("--") else args[0][1:])
        if args[0].startswith("--"):
            adj = -int(args[0][2:])
        args = args[1:]
    if not args:
        return R(out=str(_nice_of(ctx, _SHELL_PID)))
    warn = ""
    if adj < 0 and not ctx.is_root:
        warn = "nice: cannot set niceness: Permission denied"
    out = ctx.run(" ".join(shlex.quote(a) for a in args))
    m = re.match(r"^-?bash: (?:line 1: )?(.+?): (No such file or directory|command not found|Permission denied)$", out)
    if m:
        why = "No such file or directory" if m.group(2) == "command not found" else m.group(2)
        return R(err="\n".join(x for x in (warn, f"nice: '{args[0]}': {why}") if x),
                 status=126 if "Permission" in why else 127)
    return R(out=out, err=warn)


@handler("renice")
def renice(argv, ctx, stdin):
    args = argv[1:]
    prio, pids, mode = None, [], "p"
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-n", "--priority") and i + 1 < len(args):
            prio = args[i + 1]
            i += 2
            continue
        if a in ("-p", "--pid"):
            mode = "p"
        elif a in ("-g", "-u", "--pgrp", "--user"):
            mode = a.lstrip("-")[0]
        elif prio is None and re.fullmatch(r"[-+]?\d+", a):
            prio = a
        else:
            pids.append(a)
        i += 1
    if prio is None or not pids:
        return R(err="renice: not enough arguments\nTry 'renice --help' for more information.",
                 status=1)   # [verify]
    try:
        new = max(-20, min(19, int(prio)))
    except ValueError:
        return R(err=f"renice: invalid priority '{prio}'", status=1)
    if mode != "p":
        return None
    out, errs = [], []
    table = ctx.vfs.__dict__.setdefault("nice_values", {})
    for p in pids:
        if not p.isdigit():
            errs.append(f"renice: invalid ID: '{p}'")   # [verify]
            continue
        pid = int(p)
        proc = _proc(ctx, pid)
        if proc is None:
            errs.append(f"renice: failed to get priority for {pid} (process ID): No such process")
            continue
        old = table.get(pid, 0)
        if not _own(ctx, proc[1]):
            errs.append(f"renice: failed to set priority for {pid} (process ID): Operation not permitted")
            continue
        if new < old and not ctx.is_root:
            errs.append(f"renice: failed to set priority for {pid} (process ID): Permission denied")
            continue
        table[pid] = new
        out.append(f"{pid} (process ID) old priority {old}, new priority {new}")
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


def _cwd_of(ctx, pid: int) -> str:
    return ctx.vfs.cwd if pid == _SHELL_PID else "/"


@handler("pwdx")
def pwdx(argv, ctx, stdin):
    pids = argv[1:]
    if not pids:
        return R(err="\nUsage:\n pwdx [options] pid...\n\nOptions:\n -h, --help     display this help and exit\n"
                     " -V, --version  output version information and exit\n\n"
                     "For more details see pwdx(1).", status=1)   # [verify]
    out, errs = [], []
    for p in pids:
        if not p.isdigit():
            errs.append(f"pwdx: invalid process id: {p}")
            continue
        proc = _proc(ctx, int(p))
        if proc is None:
            errs.append(f"{p}: No such process")
        elif not _own(ctx, proc[1]):
            errs.append(f"{p}: Permission denied")
        else:
            out.append(f"{p}: {_cwd_of(ctx, int(p))}")
    return R(out="\n".join(out), err="\n".join(errs), status=1 if errs else 0)


@handler("fuser")
def fuser(argv, ctx, stdin):
    verbose = any(a.startswith("-") and "v" in a for a in argv[1:] if not a.startswith("--"))
    names = [a for a in argv[1:] if not a.startswith("-")]
    if not names:
        return R(err="No process specification given\nUsage: fuser [-fIMuvw] [-a|-s] [-4|-6] [-c|-m|-n SPACE]\n"
                     "             [-k [-i] [-SIGNAL]] NAME...\n       fuser -l\n       fuser -V", status=1)  # [verify]
    out, errs, found_any = [], [], False
    for n in names:
        m = re.fullmatch(r"(\d+)/(tcp|udp)", n)
        hits = []
        if m:
            if ctx.is_root:
                sockfn = ctx.extra.get("sockets")
                for s in (sockfn() if sockfn else []):
                    if s["proto"].startswith(m.group(2)) and s["local"][1] == m.group(1):
                        hits.append((s["pid"], ""))
        else:
            full = abspath(ctx, n)
            if ctx.vfs.lookup(full) is None:
                errs.append(f"{n}: No such file or directory")   # [verify]
                continue
            for pid, owner, _c, _a in _procs(ctx):
                if not _own(ctx, owner):
                    continue
                acc = ""
                if _cwd_of(ctx, pid) == full:
                    acc += "c"
                if full == "/":
                    acc += "r"
                if acc:
                    hits.append((pid, acc))
        seen = []
        for h in hits:
            if h not in seen:
                seen.append(h)
        if seen:
            found_any = True
            # the name goes to stderr and the PIDs to stdout; on a terminal they
            # share one line, so both are shown together here  [verify] spacing
            out.append(f"{n}:" + " " * max(20 - len(n) - 1, 1) + "".join(f"{pid:>6}{acc}" for pid, acc in seen))
    if verbose and found_any:
        return None
    return R(out="\n".join(out), err="\n".join(errs), status=0 if found_any else 1)


def _lsof_rows(ctx, pid: int):
    """Rows for lsof -p PID: (COMMAND, PID, USER, FD, TYPE, DEVICE, SIZE/OFF, NODE, NAME)."""
    proc = _proc(ctx, pid)
    if proc is None:
        return None
    _pid, owner, comm, _args = proc
    cmd = comm[:9]
    if not _own(ctx, owner):
        return [
            (cmd, str(pid), owner, "cwd", "unknown", "", "", "", f"/proc/{pid}/cwd (readlink: Permission denied)"),
            (cmd, str(pid), owner, "rtd", "unknown", "", "", "", f"/proc/{pid}/root (readlink: Permission denied)"),
            (cmd, str(pid), owner, "txt", "unknown", "", "", "", f"/proc/{pid}/exe (readlink: Permission denied)"),
            (cmd, str(pid), owner, "NOFD", "", "", "", "", f"/proc/{pid}/fd (opendir: Permission denied)"),
        ]
    if pid == _SHELL_PID:
        # [verify] sizes and inodes: bash 5.1-6ubuntu1 and glibc 2.35 files on 22.04
        rows = [
            ("cwd", "DIR", "259,1", "4096", "256001", ctx.vfs.cwd),
            ("rtd", "DIR", "259,1", "4096", "2", "/"),
            ("txt", "REG", "259,1", "1396520", "1311", "/usr/bin/bash"),
            ("mem", "REG", "259,1", "3048928", "3829", "/usr/lib/locale/locale-archive"),
            ("mem", "REG", "259,1", "2216304", "5409", "/usr/lib/x86_64-linux-gnu/libc.so.6"),
            ("mem", "REG", "259,1", "200136", "5561", "/usr/lib/x86_64-linux-gnu/libtinfo.so.6.3"),
            ("mem", "REG", "259,1", "27002", "5674", "/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache"),
            ("mem", "REG", "259,1", "240936", "5389", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"),
            ("0u", "CHR", "136,0", "0t0", "3", TTY),
            ("1u", "CHR", "136,0", "0t0", "3", TTY),
            ("2u", "CHR", "136,0", "0t0", "3", TTY),
            ("255u", "CHR", "136,0", "0t0", "3", TTY),
        ]
        return [(cmd, str(pid), owner, fd, typ, dev, sz, node, name) for fd, typ, dev, sz, node, name in rows]
    return [(cmd, str(pid), owner, "cwd", "DIR", "259,1", "4096", "2", "/"),
            (cmd, str(pid), owner, "rtd", "DIR", "259,1", "4096", "2", "/"),
            (cmd, str(pid), owner, "txt", "REG", "259,1", "921144", "2183", "/usr/sbin/sshd")]  # [verify]


def _lsof_table(rows) -> str:
    head = ("COMMAND", "PID", "USER", "FD", "TYPE", "DEVICE", "SIZE/OFF", "NODE", "NAME")
    # FD is the descriptor right-aligned plus its mode letter ("cwd " / "  0u"),
    # TYPE and the numeric columns are right-aligned  [verify] against lsof 4.93
    def fd_cell(fd):
        if fd and fd[-1] in "urw" and fd[:-1].isdigit():
            return fd[:-1], fd[-1]
        return fd, " "
    allr = [head] + rows
    w = [max(len(r[k]) for r in allr) for k in range(8)]
    fdw = max(len(fd_cell(r[3])[0]) for r in allr) + 1
    out = []
    for r in allr:
        core, mode = fd_cell(r[3]) if r is not head else ("FD", " ")
        fd = (f"{core:>{fdw}}{mode}") if r is not head else f"{'FD':>{fdw}} "
        out.append(f"{r[0]:<{w[0]}} {r[1]:>{w[1]}} {r[2]:>{w[2]}} {fd} {r[4]:>{w[4]}} "
                   f"{r[5]:>{w[5]}} {r[6]:>{w[6]}} {r[7]:>{w[7]}} {r[8]}".rstrip())
    return "\n".join(out)


@handler("lsof")
def lsof(argv, ctx, stdin):
    args = argv[1:]
    if "-p" not in args and not any(a.startswith("-p") and a[2:].replace(",", "").isdigit() for a in args):
        # other forms keep the existing persona answers (lsof, lsof -i, lsof -i :22)
        import state_manager as sm   # late import: state_manager imports this module
        line = " ".join(argv)
        text = ctx.persona(line)
        if text is None:
            text = sm._get_dynamic_response(line, ctx.username, ctx.client_ip, ctx.vfs, ctx.client_port)
        return None if text is None else R(out=text)
    pids = []
    for k, a in enumerate(args):
        if a == "-p" and k + 1 < len(args):
            pids += args[k + 1].split(",")
        elif a.startswith("-p") and len(a) > 2:
            pids += a[2:].split(",")
    rows = []
    for p in pids:
        if not p.lstrip("^").isdigit():
            return R(err=f"lsof: illegal process ID: {p}", status=1)   # [verify]
        r = _lsof_rows(ctx, int(p))
        if r:
            rows += r
    if not rows:
        return R(status=1)
    return R(out=_lsof_table(rows))


def _meminfo(ctx) -> dict:
    text, _e = ctx.fs.read("/proc/meminfo")
    vals = {}
    for ln in (text or "").splitlines():
        m = re.match(r"(\w+):\s+(\d+)", ln)
        if m:
            vals[m.group(1)] = int(m.group(2))
    return vals


def _vmstat_line(ctx, rng) -> str:
    mem = next((ln.split() for ln in ctx.run("free").splitlines() if ln.startswith("Mem:")), None)
    free_kb, buffcache = int(mem[3]), int(mem[5])
    mi = _meminfo(ctx)
    buff = mi.get("Buffers", buffcache // 26)
    cache = buffcache - buff
    # [derived] totals since boot are tiny on an idle box; top shows 100% idle
    return (f"{1:>2} {0:>2} {0:>6} {free_kb:>6} {buff:>6} {cache:>6} {0:>4} {0:>4} "
            f"{rng.randint(2, 6):>5} {rng.randint(3, 9):>5} {rng.randint(30, 45):>4} {rng.randint(55, 80):>4} "
            f"{0:>2} {0:>2} {100:>2} {0:>2} {0:>2}")


_VMSTAT_HEAD = ("procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
                " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st")  # [verify]


@handler("vmstat")
def vmstat(argv, ctx, stdin):
    nums = [a for a in argv[1:] if a.isdigit()]
    flags = [a for a in argv[1:] if a.startswith("-")]
    if any(f not in ("-n", "-w", "-t", "-S", "-a") for f in flags):
        return None      # -s/-d/-p/-m tables not modelled
    rng = random.Random(len(ctx.vfs.cwd))
    first = _vmstat_line(ctx, rng)
    if not nums:
        return R(out=_VMSTAT_HEAD + "\n" + first)
    delay = int(nums[0]) or 1
    if len(nums) == 1:
        return R(out=_VMSTAT_HEAD + "\n" + first, tail=HANG_SENTINEL, status=130)
    count = int(nums[1])
    idle = "{:>2} {:>2} {:>6} {:>6} {:>6} {:>6} {:>4} {:>4} {:>5} {:>5} {:>4} {:>4} {:>2} {:>2} {:>2} {:>2} {:>2}"
    lines = [first]
    parts = first.split()
    for _ in range(max(count - 1, 0)):
        lines.append(idle.format(0, 0, 0, parts[3], parts[4], parts[5], 0, 0, 0, 0,
                                 rng.randint(25, 40), rng.randint(50, 70), 0, 0, 100, 0, 0))
    add_wait(ctx, delay * max(count - 1, 0))
    return R(out=_VMSTAT_HEAD + "\n" + "\n".join(lines))


@handler("watch")
def watch(argv, ctx, stdin):
    args = argv[1:]
    interval, title = 2.0, True
    while args and args[0].startswith("-"):
        a = args[0]
        if a in ("-n", "--interval") and len(args) > 1:
            try:
                interval = max(float(args[1]), 0.1)
            except ValueError:
                return R(err=f"watch: failed to parse argument: '{args[1]}'", status=1)  # [verify]
            args = args[2:]
            continue
        if a.startswith("-n") and len(a) > 2:
            try:
                interval = max(float(a[2:]), 0.1)
            except ValueError:
                return R(err=f"watch: failed to parse argument: '{a[2:]}'", status=1)
        elif a in ("-t", "--no-title"):
            title = False
        args = args[1:]
    if not args:
        return R(err="\nUsage:\n watch [options] command\n", status=1)   # [verify] full usage
    cmd = " ".join(args)
    body = ctx.run(cmd)
    for s in ("\x00__HANG__\x00",):
        body = body.replace(s, "")
    screen = "\x1b[H\x1b[2J"
    if title:
        left = f"Every {interval:.1f}s: {cmd}"
        right = f"{HOSTNAME}: {persona_clock.now().strftime('%a %b %e %H:%M:%S %Y')}"
        gap = max(80 - len(left) - len(right), 1)
        screen += left + " " * gap + right + "\n\n"
    return R(out=screen + body, tail=HANG_SENTINEL, status=130)
