"""
Pipeline filters over VFS text: awk, sed, cut, sort, uniq, tr, base64,
md5sum/sha*sum, tee, xargs (GNU coreutils 8.32 / sed 4.8 / findutils 4.8
message formats, Ubuntu 22.04).

Every tool reads its file operands from the VFS (same read rules as cat), or
stdin when it is in a pipeline. With neither, it waits on the terminal like
the real tool (hang until Ctrl+C). sed -i and tee write back into the VFS,
subject to the same write permissions as any other file write.
"""

import base64 as b64
import hashlib
import random
import re
import shlex
import string

import awk_tool
import text_tools
from sys_tools import R, HANG_SENTINEL, handler, usage_err, write_file, chomp, abspath, can_write


def _hang(out: str = "") -> R:
    return R(out=out, tail=HANG_SENTINEL, status=130)


def _gather(tool, files, stdin, ctx, fmt="{tool}: {f}: {e}"):
    """Return (inputs, errors). inputs is a list of (name, text)."""
    inputs, errors = [], []
    if not files:
        files = ["-"]
    for f in files:
        if f == "-":
            inputs.append(("-", stdin or ""))
            continue
        text, e = ctx.fs.read(f)
        if e:
            errors.append(fmt.format(tool=tool, f=f, e=e))
            continue
        inputs.append((f, text))
    return inputs, errors


def _waits(files, stdin) -> bool:
    return stdin is None and (not files or files == ["-"])


def _out(lines) -> str:
    return "\n".join(lines)


# ── awk ──────────────────────────────────────────────────────────────────

@handler("awk", "gawk", filter=True)
def awk(argv, ctx, stdin):
    def write(path, text, append):
        write_file(ctx, path, text, append)
    out, err, status, hang = awk_tool.run(["awk"] + argv[1:], stdin, ctx.fs.read, write)
    if hang:
        return _hang()
    return R(out=chomp(out), err=err, status=status)


# ── sed ──────────────────────────────────────────────────────────────────

class _SedError(Exception):
    pass


def _sed_err(expr_no, char, msg):
    return _SedError(f"sed: -e expression #{expr_no}, char {char}: {msg}")


def _parse_addr(s, i, expr_no):
    if i < len(s) and s[i].isdigit():
        j = i
        while j < len(s) and s[j].isdigit():
            j += 1
        return ("line", int(s[i:j])), j
    if i < len(s) and s[i] == "$":
        return ("last",), i + 1
    if i < len(s) and s[i] in "/\\":
        delim = s[i]
        if delim == "\\":
            i += 1
            delim = s[i]
        j = i + 1
        buf = []
        while j < len(s) and s[j] != delim:
            if s[j] == "\\" and j + 1 < len(s):
                buf.append(s[j:j + 2])
                j += 2
                continue
            buf.append(s[j])
            j += 1
        if j >= len(s):
            raise _sed_err(expr_no, j, "unterminated address regex")
        j += 1
        flags = 0
        if j < len(s) and s[j] == "I":
            flags = re.I
            j += 1
        return ("re", "".join(buf), flags), j
    return None, i


def _split_delim(s, i, delim):
    """Read up to an unescaped delim; returns (text, index after delim) or (None, len)."""
    buf = []
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            buf.append(nxt if nxt == delim else "\\" + nxt)
            i += 2
            continue
        if c == delim:
            return "".join(buf), i + 1
        buf.append(c)
        i += 1
    return None, i


def _parse_sed(script, expr_no, extended):
    cmds = []
    i, n = 0, len(script)
    while i < n:
        while i < n and script[i] in " \t\n;":
            i += 1
        if i >= n:
            break
        a1, i = _parse_addr(script, i, expr_no)
        a2 = None
        if a1 is not None and i < n and script[i] == ",":
            a2, i = _parse_addr(script, i + 1, expr_no)
            if a2 is None:
                raise _sed_err(expr_no, i + 1, "unexpected `,'")
        while i < n and script[i] in " \t":
            i += 1
        neg = False
        if i < n and script[i] == "!":
            neg = True
            i += 1
        if i >= n:
            raise _sed_err(expr_no, i, "missing command")
        c = script[i]
        i += 1
        if c == "s":
            if i >= n:
                raise _sed_err(expr_no, i, "unterminated `s' command")
            delim = script[i]
            pat, i = _split_delim(script, i + 1, delim)
            if pat is None:
                raise _sed_err(expr_no, i, "unterminated `s' command")
            repl, i = _split_delim(script, i, delim)
            if repl is None:
                raise _sed_err(expr_no, i, "unterminated `s' command")
            flags = ""
            while i < n and script[i] not in ";\n}":
                if script[i] not in "gpiI0123456789 ":
                    raise _sed_err(expr_no, i + 1, "unknown option to `s'")
                flags += script[i]
                i += 1
            try:
                rx = re.compile(text_tools._posix_to_python(pat, extended),
                                re.I if "i" in flags.lower() and "I" in flags or "i" in flags else 0)
            except re.error:
                raise _sed_err(expr_no, i, "Invalid preceding regular expression")
            cmds.append((a1, a2, neg, "s", (rx, repl, flags)))
        elif c in "dpqQ=":
            cmds.append((a1, a2, neg, c, None))
        elif c in "aic":
            if i < n and script[i] == "\\":
                i += 1
                if i < n and script[i] == "\n":
                    i += 1
            while i < n and script[i] in " \t":
                i += 1
            end = script.find("\n", i)
            end = n if end == -1 else end
            cmds.append((a1, a2, neg, c, script[i:end]))
            i = end
        elif c in "{}":
            continue
        else:
            raise _sed_err(expr_no, i, f"unknown command: `{c}'")
    return cmds


def _sed_repl(repl, extended):
    out, i = [], 0
    while i < len(repl):
        ch = repl[i]
        if ch == "\\" and i + 1 < len(repl):
            nxt = repl[i + 1]
            if nxt.isdigit():
                out.append(f"\\g<{nxt}>")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "t":
                out.append("\t")
            elif nxt == "&":
                out.append("&")
            else:
                out.append(nxt.replace("\\", "\\\\"))
            i += 2
            continue
        if ch == "&":
            out.append("\\g<0>")
        elif ch == "\\":
            out.append("\\\\")
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _match_addr(addr, lineno, line, last):
    if addr[0] == "line":
        return lineno == addr[1]
    if addr[0] == "last":
        return last
    return bool(re.search(text_tools._posix_to_python(addr[1], True), line, addr[2]))


def _run_sed(cmds, text, quiet, extended):
    lines = text_tools._lines(text)
    out = []
    ranges = {}
    for idx, line in enumerate(lines):
        lineno, last = idx + 1, idx == len(lines) - 1
        deleted, before, after = False, [], []
        quit_now = False
        for ci, (a1, a2, neg, c, arg) in enumerate(cmds):
            if a1 is None:
                hit = True
            elif a2 is None:
                hit = _match_addr(a1, lineno, line, last)
            else:
                active = ranges.get(ci, False)
                if not active:
                    hit = _match_addr(a1, lineno, line, last)
                    if hit:
                        end_now = a2[0] == "line" and a2[1] <= lineno
                        ranges[ci] = not end_now
                else:
                    hit = True
                    if _match_addr(a2, lineno, line, last):
                        ranges[ci] = False
            if neg:
                hit = not hit
            if not hit:
                continue
            if c == "s":
                rx, repl, flags = arg
                count = 0 if "g" in flags else 1
                num = re.search(r"\d+", flags)
                if num:
                    nth = int(num.group())
                    k = [0]

                    def sub_nth(m, nth=nth, k=k, repl=repl):
                        k[0] += 1
                        return m.expand(_sed_repl(repl, extended)) if k[0] == nth else m.group()
                    new = rx.sub(sub_nth, line)
                else:
                    new = rx.sub(_sed_repl(repl, extended), line, count=count)
                changed = new != line or bool(rx.search(line))
                line = new
                if "p" in flags and changed:
                    out.append(line)
            elif c == "d":
                deleted = True
                break
            elif c == "p":
                out.append(line)
            elif c == "=":
                out.append(str(lineno))
            elif c == "i":
                before.append(arg)
            elif c == "a":
                after.append(arg)
            elif c == "c":
                if a2 is None or not ranges.get(ci, False):
                    before.append(arg)
                deleted = True
                break
            elif c == "q":
                quit_now = True
                break
            elif c == "Q":
                return out
        out.extend(before)
        if not deleted and not quiet:
            out.append(line)
        out.extend(after)
        if quit_now:
            break
    return out


@handler("sed", filter=True)
def sed(argv, ctx, stdin):
    scripts, files, quiet, inplace, extended = [], [], False, False, False
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("-n", "--quiet", "--silent"):
            quiet = True
        elif a.startswith("-i") or a.startswith("--in-place"):
            inplace = True
        elif a in ("-E", "-r", "--regexp-extended"):
            extended = True
        elif a == "-e" or a == "--expression":
            if i + 1 >= len(argv):
                return usage_err("sed", "option requires an argument -- 'e'")
            scripts.append(argv[i + 1])
            i += 1
        elif a.startswith("-e") and len(a) > 2:
            scripts.append(a[2:])
        elif a.startswith("--expression="):
            scripts.append(a.split("=", 1)[1])
        elif a.startswith("-") and len(a) > 1 and all(ch in "nirEsuz" for ch in a[1:]):
            quiet |= "n" in a
            inplace |= "i" in a
            extended |= "E" in a or "r" in a
        elif a.startswith("-") and a != "-":
            if a.startswith("--"):
                return usage_err("sed", f"unrecognized option '{a}'")
            return usage_err("sed", f"invalid option -- '{a[1]}'")
        elif not scripts and not files and not any(x in ("-e", "--expression") for x in argv[1:i]):
            scripts.append(a)
        else:
            files.append(a)
        i += 1
    if not scripts:
        return R(err="Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...", status=1)
    cmds = []
    try:
        for k, s in enumerate(scripts, 1):
            cmds.extend(_parse_sed(s, k, extended))
    except _SedError as e:
        return R(err=str(e), status=1)

    if inplace:
        if not files:
            return R(err="sed: no input files", status=1)  # [verify]
        errors = []
        for f in files:
            text, e = ctx.fs.read(f)
            if e:
                errors.append(f"sed: can't read {f}: {e}")
                continue
            full = abspath(ctx, f)
            if not can_write(ctx, f):
                parent = full.rsplit("/", 1)[0] or "/"
                tmp = "sed" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(6))
                errors.append(f"sed: couldn't open temporary file {parent.rstrip('/')}/{tmp}: Permission denied")
                continue
            new = _run_sed(cmds, text, quiet, extended)
            write_file(ctx, f, "\n".join(new) + ("\n" if new else ""))
        return R(err="\n".join(errors), status=4 if errors else 0)

    if _waits(files, stdin):
        return _hang()
    inputs, errors = _gather("sed", files, stdin, ctx, "sed: can't read {f}: {e}")
    text = "".join(t if t.endswith("\n") or not t else t + "\n" for _n, t in inputs)
    out = _run_sed(cmds, text, quiet, extended)
    return R(out=_out(out), err="\n".join(errors), status=2 if errors else 0)


# ── cut ──────────────────────────────────────────────────────────────────

def _ranges(spec, tool):
    out = []
    for part in spec.split(","):
        m = re.match(r"^(\d*)-(\d*)$|^(\d+)$", part)
        if not m:
            return None
        if m.group(3):
            n = int(m.group(3))
            out.append((n, n))
        else:
            a = int(m.group(1)) if m.group(1) else 1
            b = int(m.group(2)) if m.group(2) else 10 ** 9
            out.append((a, b))
    if any(a == 0 for a, _ in out):
        return "zero"
    return out


@handler("cut", filter=True)
def cut(argv, ctx, stdin):
    delim, fields, chars, only_delim, files = "\t", None, None, False, []
    i = 1
    while i < len(argv):
        a = argv[i]
        def val():
            nonlocal i
            if len(a) > 2:
                return a[2:]
            i += 1
            return argv[i] if i < len(argv) else None
        if a.startswith("-d"):
            delim = val()
            if delim is None or len(delim) != 1:
                return usage_err("cut", "the delimiter must be a single character")
        elif a.startswith("-f"):
            fields = val()
        elif a.startswith("-c") or a.startswith("-b"):
            chars = val()
        elif a == "-s":
            only_delim = True
        elif a.startswith("--delimiter="):
            delim = a.split("=", 1)[1]
        elif a.startswith("--fields="):
            fields = a.split("=", 1)[1]
        elif a.startswith("-") and a != "-":
            return usage_err("cut", f"invalid option -- '{a[1:2]}'")
        else:
            files.append(a)
        i += 1
    spec = fields if fields is not None else chars
    if spec is None:
        return usage_err("cut", "you must specify a list of bytes, characters, or fields")
    rng = _ranges(spec, "cut")
    if rng is None:
        return usage_err("cut", f"invalid field value '{spec}'" if fields else f"invalid byte/character position '{spec}'")
    if rng == "zero":
        return usage_err("cut", "fields are numbered from 1" if fields else "byte/character positions are numbered from 1")
    if _waits(files, stdin):
        return _hang()
    inputs, errors = _gather("cut", files, stdin, ctx)
    out = []
    for _n, text in inputs:
        for line in text_tools._lines(text):
            if fields is not None:
                if delim not in line:
                    if not only_delim:
                        out.append(line)
                    continue
                parts = line.split(delim)
                keep = [p for k, p in enumerate(parts, 1) if any(a <= k <= b for a, b in rng)]
                out.append(delim.join(keep))
            else:
                out.append("".join(ch for k, ch in enumerate(line, 1) if any(a <= k <= b for a, b in rng)))
    return R(out=_out(out), err="\n".join(errors), status=1 if errors else 0)


# ── sort / uniq ──────────────────────────────────────────────────────────

@handler("sort", filter=True)
def sort(argv, ctx, stdin):
    rev = num = uniq = fold = False
    key, sep, files = None, None, []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a.startswith("-k"):
            key = a[2:] or (argv[i + 1] if i + 1 < len(argv) else "1")
            if len(a) == 2:
                i += 1
        elif a.startswith("-t"):
            sep = a[2:] or (argv[i + 1] if i + 1 < len(argv) else None)
            if len(a) == 2:
                i += 1
        elif a.startswith("-") and a != "-" and not a.startswith("--"):
            for ch in a[1:]:
                if ch == "r":
                    rev = True
                elif ch in "nhg":
                    num = True
                elif ch == "u":
                    uniq = True
                elif ch == "f":
                    fold = True
                elif ch not in "bsV":
                    return usage_err("sort", f"invalid option -- '{ch}'", 2)
        elif a.startswith("--"):
            pass
        else:
            files.append(a)
        i += 1
    if _waits(files, stdin):
        return _hang()
    inputs, errors = _gather("sort", files, stdin, ctx, "{tool}: cannot read: {f}: {e}")
    lines = [ln for _n, t in inputs for ln in text_tools._lines(t)]
    kidx = None
    if key:
        m = re.match(r"(\d+)", key)
        kidx = int(m.group(1)) if m else 1
        num = num or "n" in key

    def field(line):
        if kidx is None:
            return line
        parts = line.split(sep) if sep else line.split()
        return parts[kidx - 1] if kidx - 1 < len(parts) else ""

    def k(line):
        f = field(line)
        if num:
            m = re.match(r"\s*(-?\d+(?:\.\d+)?)", f)
            return (float(m.group(1)) if m else 0.0, line)
        f = f.lower() if fold else f
        # C.UTF-8 collation (the persona's LANG) is byte order.
        return (f, line)
    lines.sort(key=k, reverse=rev)
    if uniq:
        seen, res = set(), []
        for ln in lines:
            kk = k(ln)[0]
            if kk not in seen:
                seen.add(kk)
                res.append(ln)
        lines = res
    return R(out=_out(lines), err="\n".join(errors), status=2 if errors else 0)


@handler("uniq", filter=True)
def uniq(argv, ctx, stdin):
    count = dup = only = False
    files = []
    for a in argv[1:]:
        if a.startswith("-") and a != "-" and not a.startswith("--"):
            for ch in a[1:]:
                if ch == "c":
                    count = True
                elif ch == "d":
                    dup = True
                elif ch == "u":
                    only = True
                elif ch != "i":
                    return usage_err("uniq", f"invalid option -- '{ch}'")
        elif a in ("--count",):
            count = True
        else:
            files.append(a)
    if _waits(files[:1], stdin):
        return _hang()
    inputs, errors = _gather("uniq", files[:1], stdin, ctx)
    if errors:
        return R(err=errors[0], status=1)
    groups = []
    for ln in text_tools._lines(inputs[0][1]):
        if groups and groups[-1][0] == ln:
            groups[-1][1] += 1
        else:
            groups.append([ln, 1])
    out = []
    for ln, c in groups:
        if dup and c < 2 or only and c > 1:
            continue
        out.append(f"{c:7d} {ln}" if count else ln)
    return R(out=_out(out))


# ── tr ───────────────────────────────────────────────────────────────────

_TR_CLASSES = {
    "upper": string.ascii_uppercase, "lower": string.ascii_lowercase,
    "digit": string.digits, "alpha": string.ascii_letters,
    "alnum": string.ascii_letters + string.digits, "space": " \t\n\r\f\v",
    "blank": " \t", "punct": string.punctuation, "xdigit": string.hexdigits,
}


def _tr_set(spec):
    out, i = [], 0
    esc = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", "a": "\a", "f": "\f", "v": "\v"}
    chars = []
    while i < len(spec):
        m = re.match(r"\[:(\w+):\]", spec[i:])
        if m and m.group(1) in _TR_CLASSES:
            chars.extend(_TR_CLASSES[m.group(1)])
            i += m.end()
            continue
        if spec[i] == "\\" and i + 1 < len(spec):
            m = re.match(r"\\([0-7]{1,3})", spec[i:])
            if m:
                chars.append(chr(int(m.group(1), 8)))
                i += m.end()
                continue
            chars.append(esc.get(spec[i + 1], spec[i + 1]))
            i += 2
            continue
        chars.append(spec[i])
        i += 1
    # ranges a-z
    k = 0
    while k < len(chars):
        if k + 2 < len(chars) and chars[k + 1] == "-" and ord(chars[k]) <= ord(chars[k + 2]):
            out.extend(chr(c) for c in range(ord(chars[k]), ord(chars[k + 2]) + 1))
            k += 3
        else:
            out.append(chars[k])
            k += 1
    return out


@handler("tr", filter=True)
def tr(argv, ctx, stdin):
    delete = squeeze = False
    sets = []
    for a in argv[1:]:
        if a.startswith("-") and len(a) > 1 and not sets and all(ch in "dsc" for ch in a[1:]):
            delete |= "d" in a
            squeeze |= "s" in a
        else:
            sets.append(a)
    if not sets:
        return usage_err("tr", "missing operand")
    if not delete and not squeeze and len(sets) < 2:
        return usage_err("tr", f"missing operand after '{sets[0]}'\nTwo strings must be given when translating.".replace("\nTwo", "\nTwo"))
    if len(sets) > 2 or (delete and not squeeze and len(sets) > 1):
        return usage_err("tr", f"extra operand '{sets[-1]}'")
    if stdin is None:
        return _hang()
    s1 = _tr_set(sets[0])
    text = stdin
    if delete:
        text = "".join(ch for ch in text if ch not in s1)
        sq = _tr_set(sets[1]) if squeeze and len(sets) > 1 else []
    else:
        if len(sets) > 1:
            s2 = _tr_set(sets[1])
            if s2:
                s2 = s2 + [s2[-1]] * (len(s1) - len(s2))
                table = {}
                for a, b in zip(s1, s2):
                    table.setdefault(a, b)
                text = "".join(table.get(ch, ch) for ch in text)
            sq = s2 if squeeze else []
        else:
            sq = s1
    if squeeze and sq:
        text = re.sub("([" + re.escape("".join(sorted(set(sq)))) + "])\\1+", r"\1", text)
    return R(out=chomp(text))


# ── base64 / checksums ───────────────────────────────────────────────────

@handler("base64", filter=True)
def base64_tool(argv, ctx, stdin):
    decode, wrap, files = False, 76, []
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("-d", "--decode", "-di", "-id"):
            decode = True
        elif a == "-i" or a == "--ignore-garbage":
            pass
        elif a.startswith("-w"):
            v = a[2:] or (argv[i + 1] if i + 1 < len(argv) else "")
            if len(a) == 2:
                i += 1
            wrap = int(v) if v.isdigit() else 76
        elif a.startswith("--wrap="):
            v = a.split("=", 1)[1]
            wrap = int(v) if v.isdigit() else 76
        elif a.startswith("-") and a != "-":
            return usage_err("base64", f"invalid option -- '{a[1:2]}'")
        else:
            files.append(a)
        i += 1
    if len(files) > 1:
        return usage_err("base64", f"extra operand '{files[1]}'")
    if _waits(files, stdin):
        return _hang()
    inputs, errors = _gather("base64", files, stdin, ctx)
    if errors:
        return R(err=errors[0], status=1)
    data = inputs[0][1]
    if files and files[0] != "-":
        data = text_tools._as_file_text(data)
    if decode:
        clean = re.sub(r"\s", "", data)
        try:
            raw = b64.b64decode(clean + "=" * (-len(clean) % 4), validate=True)
        except Exception:
            return R(err="base64: invalid input", status=1)
        return R(out=chomp(raw.decode("utf-8", "replace")))
    enc = b64.b64encode(data.encode("utf-8")).decode()
    if wrap:
        enc = "\n".join(enc[k:k + wrap] for k in range(0, len(enc), wrap))
    return R(out=enc)


def _checksum(algo):
    tool = algo + "sum"

    def fn(argv, ctx, stdin):
        files = [a for a in argv[1:] if not (a.startswith("-") and a != "-")]
        bad = [a for a in argv[1:] if a.startswith("-") and a != "-" and a not in ("-b", "-t", "--tag")]
        if bad:
            return usage_err(tool, f"unrecognized option '{bad[0]}'" if bad[0].startswith("--")
                             else f"invalid option -- '{bad[0][1:2]}'")
        if _waits(files, stdin):
            return _hang()
        out, errors = [], []
        for f in files or ["-"]:
            if f == "-":
                text = stdin or ""
            else:
                text, e = ctx.fs.read(f)
                if e:
                    errors.append(f"{tool}: {f}: {e}")
                    continue
                text = text_tools._as_file_text(text)
            digest = hashlib.new(algo, text.encode("utf-8")).hexdigest()
            out.append(f"{digest}  {f}")
        return R(out=_out(out), err="\n".join(errors), status=1 if errors else 0)
    return fn


for _algo in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
    handler(_algo + "sum", filter=True)(_checksum(_algo))


@handler("seq")
def seq(argv, ctx, stdin):
    sep, nums = "\n", []
    args = argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-s" and i + 1 < len(args):
            sep = args[i + 1]
            i += 1
        elif a == "-w":
            pass
        else:
            nums.append(a)
        i += 1
    try:
        vals = [float(x) for x in nums]
    except ValueError:
        bad = next(x for x in nums if not re.fullmatch(r"-?\d+(\.\d+)?", x))
        return usage_err("seq", f"invalid floating point argument: ‘{bad}’")  # [verify]
    if not vals or len(vals) > 3:
        return usage_err("seq", "missing operand" if not vals else f"extra operand ‘{nums[3]}’")
    first, step, last = (1.0, 1.0, vals[0]) if len(vals) == 1 else \
        (vals[0], 1.0, vals[1]) if len(vals) == 2 else (vals[0], vals[1], vals[2])
    if step == 0:
        return usage_err("seq", "invalid Zero increment value: ‘0’")
    out, x = [], first
    while (x <= last if step > 0 else x >= last) and len(out) < 100000:
        out.append(str(int(x)) if x == int(x) else f"{x:g}")
        x += step
    return R(out=sep.join(out))


# ── tee / xargs ──────────────────────────────────────────────────────────

@handler("tee", filter=True)
def tee(argv, ctx, stdin):
    append = any(a in ("-a", "--append") for a in argv[1:])
    files = [a for a in argv[1:] if not a.startswith("-")]
    if stdin is None:
        return _hang()
    errors = []
    for f in files:
        e = write_file(ctx, f, stdin, append)
        if e:
            errors.append(f"tee: {f}: {e}")
    return R(out=chomp(stdin), err="\n".join(errors), status=1 if errors else 0, err_last=True)


_XARGS_ESC = {"\\n": "\n", "\\t": "\t", "\\0": "\0", "\\\\": "\\"}


@handler("xargs", filter=True)
def xargs(argv, ctx, stdin):
    i, src, delim, repl, per = 1, None, None, None, None
    while i < len(argv) and argv[i].startswith("-"):
        a = argv[i]
        if a in ("-a", "--arg-file"):
            src = argv[i + 1] if i + 1 < len(argv) else None
            i += 1
        elif a == "-0" or a == "--null":
            delim = "\0"
        elif a == "-d":
            spec = argv[i + 1] if i + 1 < len(argv) else ""
            i += 1
            if len(spec) == 1:
                delim = spec
            elif spec in _XARGS_ESC:
                delim = _XARGS_ESC[spec]
            else:
                shown = spec.strip("'")
                return R(err=f"xargs: Invalid input delimiter specification '{shown}': the delimiter "
                             "must be either a single character or an escape sequence starting with \\.",
                         status=1)  # [real]
        elif a == "-I":
            repl = argv[i + 1] if i + 1 < len(argv) else "{}"
            i += 1
        elif a.startswith("-n"):
            v = a[2:] or (argv[i + 1] if i + 1 < len(argv) else "1")
            if len(a) == 2:
                i += 1
            per = int(v) if v.isdigit() else None
        elif a in ("-r", "--no-run-if-empty", "-t", "-p"):
            pass
        else:
            return usage_err("xargs", f"invalid option -- '{a[1:2]}'")
        i += 1
    cmd = argv[i:] or ["echo"]
    if src is not None:
        text, e = ctx.fs.read(src)
        if e:
            return R(err=f"xargs: Cannot open input file ‘{src}’: {e}", status=1)  # [real]
    elif stdin is None:
        return _hang()
    else:
        text = stdin
    if delim is not None:
        items = [x for x in text.split(delim) if x != ""]
        if delim == "\n" or delim == "\0":
            items = [x for x in items if x]
    else:
        try:
            items = shlex.split(text)
        except ValueError:
            return R(err="xargs: unmatched single quote; by default quotes are special to xargs unless you use the -0 option",
                     status=1)  # [verify]
    outputs = []
    if repl is not None:
        lines = [x for x in text.split("\n") if x.strip()]
        batches = [[x] for x in lines]
    elif per:
        batches = [items[k:k + per] for k in range(0, len(items), per)]
    else:
        batches = [items] if items or not argv[i:] else [[]]
    for batch in batches[:200]:
        if repl is not None:
            words = [w.replace(repl, batch[0]) for w in cmd]
        else:
            words = cmd + batch
        outputs.append(ctx.run(" ".join(shlex.quote(w) for w in words)))
    return R(out=_out([o for o in outputs if o]))
