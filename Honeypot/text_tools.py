"""
Deterministic grep / head / tail / wc over the session's virtual filesystem.

Each tool takes argv (already shell-split), optional piped stdin text and a
FileSource, and returns a ToolResult. Output strings follow GNU grep 3.7 and
coreutils 8.32 (Ubuntu 22.04) formats; nothing here touches the real disk.
"""
import re
import shlex
from dataclasses import dataclass, field
from fnmatch import fnmatch

TEXT_TOOLS = {"grep", "egrep", "fgrep", "head", "tail", "wc"}

ENOENT = "No such file or directory"
EISDIR = "Is a directory"
EACCES = "Permission denied"
EIO = "Input/output error"

# Process memory files: they exist, but reading from offset 0 (unmapped) fails.
_PROC_MEM = re.compile(r"^/proc/(?:self|thread-self|\d+)/mem$")


def is_proc_mem(abs_path: str) -> bool:
    return bool(_PROC_MEM.match(abs_path))


@dataclass
class ToolResult:
    out: list = field(default_factory=list)   # stdout lines
    err: list = field(default_factory=list)   # stderr lines
    hang: bool = False                         # waiting on terminal stdin (no file given)
    status: int = None                         # exit status when output alone does not tell (grep -q)


class FileSource:
    """Read-only view of the VFS used by the text tools.

    `denied(abs_path)` says whether the non-root user may not read a path.
    `special(abs_path)` returns persona text for paths the VFS does not hold
    (e.g. /proc files), or None.
    """

    def __init__(self, vfs, denied, special):
        self.vfs = vfs
        self.denied = denied
        self.special = special

    def read(self, path: str):
        """Return (content, error) where error is None or an errno message."""
        full = self.vfs._resolve_path(path)
        if self.denied(full):
            return None, EACCES
        if is_proc_mem(full):
            return None, EIO
        sp = self.special(full)
        if sp is not None:
            return sp, None
        if self.vfs._get_dir(full) is not None:
            return None, EISDIR
        d, name, _ = self.vfs._resolve_file(path)
        if d is None or name not in d.files:
            return None, ENOENT
        if name in getattr(d, "link_targets", {}):
            text = self.vfs.read_link_target(d, name, path)
            return (None, ENOENT) if text is None else (text, None)
        return d.contents.get(name, ""), None

    def walk(self, path: str):
        """Yield (display_path, content, error) for every file under path (grep -r)."""
        full = self.vfs._resolve_path(path)
        if self.denied(full):
            yield path, None, EACCES
            return
        d = self.vfs._get_dir(full)
        if d is None:
            content, error = self.read(path)
            yield path, content, error
            return
        prefix = "" if path == "." else path.rstrip("/") + "/"
        if path == "/":
            prefix = "/"
        for name in sorted(d.files):
            sub_full = full.rstrip("/") + "/" + name
            if self.denied(sub_full):
                yield prefix + name, None, EACCES
            else:
                sp = self.special(sub_full)
                yield prefix + name, (sp if sp is not None else d.contents.get(name, "")), None
        for name in sorted(d.subdirs):
            yield from self.walk(prefix + name if prefix else name)


# ── helpers ───────────────────────────────────────────────────────────────

def _lines(text: str) -> list:
    """Split file text into lines; a missing final newline is implied."""
    if not text:
        return []
    if text.endswith("\n"):
        text = text[:-1]
    return text.split("\n")


def _as_file_text(text: str) -> str:
    """File text as it would be on disk (always newline-terminated)."""
    if text and not text.endswith("\n"):
        return text + "\n"
    return text


def _parse_count(value: str):
    """Parse a head/tail count; returns int or None when invalid."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _usage_error(tool: str, message: str) -> ToolResult:
    return ToolResult(err=[f"{tool}: {message}", f"Try '{tool} --help' for more information."])


# ── grep ──────────────────────────────────────────────────────────────────

_GREP_USAGE = ["Usage: grep [OPTION]... PATTERNS [FILE]...",
               "Try 'grep --help' for more information."]

_POSIX_CLASSES = {
    "alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z",
    "lower": "a-z", "space": r" \t\n\r\f\v", "blank": r" \t", "punct": r"!-/:-@\[-`{-~",
    "xdigit": "0-9A-Fa-f", "cntrl": r"\x00-\x1f\x7f", "print": r"\x20-\x7e",
    "graph": r"\x21-\x7e", "word": r"\w",
}


def _posix_to_python(pat: str, extended: bool) -> str:
    """Translate a POSIX BRE/ERE (GNU flavour) into a Python regex."""
    out = []
    i, n = 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "[":
            # bracket expression: copy through to the closing ']'
            j = i + 1
            body = ["["]
            if j < n and pat[j] == "^":
                body.append("^")
                j += 1
            if j < n and pat[j] == "]":
                body.append(r"\]")
                j += 1
            closed = False
            while j < n:
                if pat[j] == "]":
                    closed = True
                    break
                m = re.match(r"\[:(\w+):\]", pat[j:])
                if m and m.group(1) in _POSIX_CLASSES:
                    body.append(_POSIX_CLASSES[m.group(1)])
                    j += m.end()
                    continue
                body.append("\\\\" if pat[j] == "\\" else pat[j])
                j += 1
            if not closed:
                raise re.error("unterminated character set")
            body.append("]")
            out.append("".join(body))
            i = j + 1
            continue
        if c == "\\" and i + 1 < n:
            nxt = pat[i + 1]
            if nxt in "<>":
                out.append(r"\b")
            elif nxt.isdigit() or nxt in "wWsSbB":
                out.append("\\" + nxt)
            elif not extended and nxt in "|+?(){}":
                out.append(nxt)
            else:
                out.append(re.escape(nxt))
            i += 2
            continue
        if not extended and c in "|+?(){}":
            out.append("\\" + c)
        elif c == "*" and (not out or out[-1] in ("^", "(", "\\(")) and not extended:
            out.append(r"\*")
        else:
            out.append(c)
        i += 1
    return "".join(out)


def grep(argv: list, stdin, fs: FileSource) -> ToolResult:
    tool = argv[0]
    extended = tool == "egrep"
    fixed = tool == "fgrep"
    opts = {k: False for k in "ivnclLwxoqsrhHz"}
    patterns, files = [], []
    max_count = None
    after = before = 0
    includes, excludes = [], []

    long_flags = {
        "--ignore-case": "i", "--invert-match": "v", "--line-number": "n",
        "--count": "c", "--files-with-matches": "l", "--files-without-match": "L",
        "--word-regexp": "w", "--line-regexp": "x", "--only-matching": "o",
        "--quiet": "q", "--silent": "q", "--no-messages": "s", "--recursive": "r",
        "--dereference-recursive": "r", "--no-filename": "h", "--with-filename": "H",
    }
    args = argv[1:]
    # GNU grep permutes arguments: the first operand is the pattern unless
    # one was given with -e/--regexp anywhere on the line.
    pattern_given = _has_e(args)
    pattern_operand_taken = False
    i = 0
    only_operands = False
    while i < len(args):
        a = args[i]
        if only_operands or a == "-" or not a.startswith("-"):
            if pattern_given or pattern_operand_taken:
                files.append(a)
            else:
                patterns.append(a)
                pattern_operand_taken = True
            i += 1
            continue
        if a == "--":
            only_operands = True
            i += 1
            continue
        if a.startswith("--"):
            name, _, val = a.partition("=")
            if name in long_flags:
                opts[long_flags[name]] = True
            elif name in ("--color", "--colour"):
                pass
            elif name == "--extended-regexp":
                extended = True
            elif name == "--fixed-strings":
                fixed = True
            elif name in ("--basic-regexp", "--perl-regexp"):
                extended = name == "--perl-regexp"
            elif name == "--regexp" and val:
                patterns.append(val)
            elif name == "--max-count" and val:
                max_count = _parse_count(val)
            elif name == "--include" and val:
                includes.append(val)
            elif name == "--exclude" and val:
                excludes.append(val)
            elif name in ("--after-context", "--before-context", "--context") and val:
                num = _parse_count(val) or 0
                if name != "--before-context":
                    after = num
                if name != "--after-context":
                    before = num
            else:
                return ToolResult(err=[f"grep: unrecognized option '{a}'"] + _GREP_USAGE)
            i += 1
            continue
        # short option cluster, e.g. -rni or -e PATTERN or -A3
        j = 1
        while j < len(a):
            ch = a[j]
            if ch in "eABCm":
                val = a[j + 1:]
                if not val:
                    i += 1
                    if i >= len(args):
                        return ToolResult(err=[f"grep: option requires an argument -- '{ch}'"] + _GREP_USAGE)
                    val = args[i]
                if ch == "e":
                    patterns.append(val)
                elif ch == "m":
                    max_count = _parse_count(val)
                else:
                    num = _parse_count(val)
                    if num is None or num < 0:
                        return ToolResult(err=[f"grep: {val}: invalid context length argument"])
                    if ch in "AC":
                        after = num
                    if ch in "BC":
                        before = num
                break
            if ch == "E":
                extended = True
            elif ch == "F":
                fixed = True
            elif ch == "G":
                extended = fixed = False
            elif ch == "P":
                extended = True
            elif ch == "R":
                opts["r"] = True
            elif ch == "a" or ch == "I":
                pass
            elif ch in opts:
                opts[ch] = True
            elif ch.isdigit():
                num = int(re.match(r"\d+", a[j:]).group())
                after = before = num
                break
            else:
                return ToolResult(err=[f"grep: invalid option -- '{ch}'"] + _GREP_USAGE)
            j += 1
        i += 1

    if not patterns:
        return ToolResult(err=list(_GREP_USAGE))

    # compile
    pattern_list = [p for pat in patterns for p in pat.split("\n")]
    if fixed:
        parts = [re.escape(p) for p in pattern_list]
    else:
        try:
            parts = [_posix_to_python(p, extended) for p in pattern_list]
        except re.error:
            return ToolResult(err=["grep: Unmatched [, [^, [:, [., or [="])
    body = "|".join(f"(?:{p})" for p in parts)
    if opts["w"]:
        body = rf"(?<!\w)(?:{body})(?!\w)"
    if opts["x"]:
        body = rf"^(?:{body})$"
    try:
        rx = re.compile(body, re.IGNORECASE if opts["i"] else 0)
    except re.error as e:
        msg = str(e)
        if "parenthesis" in msg or "subpattern" in msg:
            return ToolResult(err=["grep: Unmatched ( or \\("])
        if "character set" in msg:
            return ToolResult(err=["grep: Unmatched [, [^, [:, [., or [="])
        return ToolResult(err=["grep: Invalid regular expression"])

    result = ToolResult()

    # collect inputs: (display name, content or None, error or None)
    inputs = []
    if not files:
        if opts["r"]:
            files = ["."]
        elif stdin is None:
            result.hang = True
            return result
    if files:
        for f in files:
            if f == "-":
                inputs.append(("(standard input)", stdin or "", None))
            elif opts["r"]:
                for disp, content, error in fs.walk(f):
                    base = disp.rsplit("/", 1)[-1]
                    if content is not None and includes and not any(fnmatch(base, g) for g in includes):
                        continue
                    if content is not None and any(fnmatch(base, g) for g in excludes):
                        continue
                    inputs.append((disp, content, error))
            else:
                content, error = fs.read(f)
                inputs.append((f, content, error))
    else:
        inputs.append(("(standard input)", stdin, None))

    show_name = (len(inputs) > 1 or opts["r"]) and not opts["h"]
    if opts["H"]:
        show_name = True

    for name, content, error in inputs:
        if error:
            if not opts["s"]:
                result.err.append(f"grep: {name}: {error}")
            continue
        lines = _lines(content)
        matched_idx = []
        for idx, line in enumerate(lines):
            if bool(rx.search(line)) != opts["v"]:
                matched_idx.append(idx)
                if max_count is not None and len(matched_idx) >= max_count:
                    break
        if opts["q"]:
            if matched_idx:
                return ToolResult(err=result.err, status=0)
            continue
        if opts["l"]:
            if matched_idx:
                result.out.append(name)
            continue
        if opts["L"]:
            if not matched_idx:
                result.out.append(name)
            continue
        if opts["c"]:
            result.out.append(f"{name}:{len(matched_idx)}" if show_name else str(len(matched_idx)))
            continue

        def prefix(idx, sep):
            p = f"{name}{sep}" if show_name else ""
            if opts["n"]:
                p += f"{idx + 1}{sep}"
            return p

        if opts["o"]:
            if opts["v"]:
                continue
            for idx in matched_idx:
                for m in rx.finditer(lines[idx]):
                    if m.group(0):
                        result.out.append(prefix(idx, ":") + m.group(0))
            continue

        if not (after or before):
            for idx in matched_idx:
                result.out.append(prefix(idx, ":") + lines[idx])
            continue

        # context output with "--" between non-adjacent groups
        matched = set(matched_idx)
        last_printed = None
        for idx in matched_idx:
            start = max(0, idx - before)
            end = min(len(lines) - 1, idx + after)
            if last_printed is not None and start > last_printed + 1:
                result.out.append("--")
            for k in range(max(start, (last_printed or -1) + 1), end + 1):
                result.out.append(prefix(k, ":" if k in matched else "-") + lines[k])
            last_printed = max(last_printed or -1, end)
    return result


def _has_e(args: list) -> bool:
    """True when a pattern is supplied via -e/--regexp (so all operands are files)."""
    for a in args:
        if a == "--":
            return False
        if a.startswith("--regexp"):
            return True
        if a.startswith("-") and not a.startswith("--") and "e" in a[1:]:
            # -e must be a flag in the cluster, not part of an attached value
            m = re.match(r"-([a-zA-Z]*?)e", a)
            if m and not any(ch in "ABCm" for ch in m.group(1)):
                return True
    return False


# ── head / tail ───────────────────────────────────────────────────────────

def _head_tail(argv: list, stdin, fs: FileSource, is_tail: bool) -> ToolResult:
    tool = "tail" if is_tail else "head"
    count, by_bytes, from_start = 10, False, False
    quiet = verbose = follow = False
    files = []
    args = argv[1:]

    # obsolete forms: head -5 / tail -5 / tail +5 as the first argument
    if args and re.fullmatch(r"-\d+", args[0]):
        count = int(args[0][1:])
        args = args[1:]
    elif is_tail and args and re.fullmatch(r"\+\d+", args[0]):
        count, from_start = int(args[0][1:]), True
        args = args[1:]

    i = 0
    while i < len(args):
        a = args[i]
        if a == "-" or not a.startswith("-"):
            files.append(a)
            i += 1
            continue
        name, _, val = a.partition("=")
        if name in ("--lines", "--bytes") or (a[:2] in ("-n", "-c") and not a.startswith("--")):
            by_bytes = name == "--bytes" or a.startswith("-c")
            if not a.startswith("--"):
                val = a[2:]
            if not val:
                i += 1
                if i >= len(args):
                    return _usage_error(tool, f"option requires an argument -- '{a[1]}'")
                val = args[i]
            if is_tail and val.startswith("+"):
                from_start = True
                val = val[1:]
            num = _parse_count(val)
            if num is None:
                kind = "bytes" if by_bytes else "lines"
                return ToolResult(err=[f"{tool}: invalid number of {kind}: '{val}'"])
            count = num
            i += 1
            continue
        if a in ("-q", "--quiet", "--silent"):
            quiet, verbose = True, False
        elif a in ("-v", "--verbose"):
            verbose, quiet = True, False
        elif is_tail and (a in ("-f", "-F", "--retry") or name == "--follow"):
            follow = True
        elif a.startswith("--"):
            return _usage_error(tool, f"unrecognized option '{a}'")
        else:
            bad = next((ch for ch in a[1:] if ch not in ("fF" if is_tail else "")), None)
            if bad is None:
                follow = True
            else:
                return _usage_error(tool, f"invalid option -- '{bad}'")
        i += 1

    result = ToolResult()
    if not files:
        if stdin is None:
            result.hang = True
            return result
        files = ["-"]

    show_headers = verbose or (len(files) > 1 and not quiet)
    first = True
    for f in files:
        disp = "standard input" if f == "-" else f
        if f == "-":
            content, error = (stdin or ""), None
        else:
            content, error = fs.read(f)
        if error:
            if error == EISDIR:
                result.err.append(f"{tool}: error reading '{f}': {error}")
            else:
                result.err.append(f"{tool}: cannot open '{f}' for reading: {error}")
            continue
        if show_headers:
            if not first:
                result.out.append("")
            result.out.append(f"==> {disp} <==")
        first = False
        if by_bytes:
            data = _as_file_text(content).encode()
            if is_tail:
                chunk = data[max(count - 1, 0):] if from_start else (data[-count:] if count else b"")
            else:
                chunk = data[:count] if count >= 0 else data[:count]
            text = chunk.decode(errors="replace")
            if text:
                result.out.extend(_lines(text) if text.endswith("\n") else text.split("\n"))
            continue
        lines = _lines(content)
        if is_tail:
            chunk = lines[max(count - 1, 0):] if from_start else (lines[-count:] if count else [])
        else:
            chunk = lines[:count] if count >= 0 else lines[:count]
        result.out.extend(chunk)
    if follow and stdin is None:
        result.hang = True
    return result


def head(argv, stdin, fs):
    return _head_tail(argv, stdin, fs, is_tail=False)


def tail(argv, stdin, fs):
    return _head_tail(argv, stdin, fs, is_tail=True)


# ── wc ────────────────────────────────────────────────────────────────────

def wc(argv: list, stdin, fs: FileSource) -> ToolResult:
    flags = set()
    files = []
    long_map = {"--lines": "l", "--words": "w", "--bytes": "c", "--chars": "m",
                "--max-line-length": "L"}
    for a in argv[1:]:
        if a == "-" or not a.startswith("-"):
            files.append(a)
        elif a.startswith("--"):
            if a not in long_map:
                return _usage_error("wc", f"unrecognized option '{a}'")
            flags.add(long_map[a])
        else:
            for ch in a[1:]:
                if ch not in "lwcmL":
                    return _usage_error("wc", f"invalid option -- '{ch}'")
                flags.add(ch)
    if not flags:
        flags = {"l", "w", "c"}
    order = [f for f in ("l", "w", "m", "c", "L") if f in flags]

    result = ToolResult()
    if not files:
        if stdin is None:
            result.hang = True
            return result
        files = ["-"]

    rows, totals, regular_bytes, non_regular = [], [0] * len(order), 0, False
    for f in files:
        if f == "-":
            content, error, non_regular = (stdin or ""), None, True
        else:
            content, error = fs.read(f)
        if error:
            result.err.append(f"wc: {f}: {error}")
            if error == EISDIR:
                non_regular = True
                rows.append(([0] * len(order), f))
            continue
        text = _as_file_text(content)
        if f != "-":
            regular_bytes += len(text.encode())
        lines = _lines(text)
        counts = {
            "l": text.count("\n"),
            "w": len(text.split()),
            "m": len(text),
            "c": len(text.encode()),
            "L": max((len(line.expandtabs()) for line in lines), default=0),
        }
        vals = [counts[k] for k in order]
        totals = [t + v for t, v in zip(totals, vals)]
        rows.append((vals, "" if f == "-" else f))
    if len(files) > 1:
        rows.append((totals, "total"))

    # GNU wc column width: 1 for a single count of a single input, 7 when any
    # input is not a regular file (pipe, directory), otherwise the digit count
    # of the total size in bytes.
    if len(order) == 1 and len(files) == 1:
        width = 1
    elif non_regular:
        width = 7
    else:
        width = max(len(str(regular_bytes)), 1)
    for vals, name in rows:
        line = " ".join(str(v).rjust(width) for v in vals)
        result.out.append(f"{line} {name}" if name else line)
    return result


TOOLS = {"grep": grep, "egrep": grep, "fgrep": grep, "head": head, "tail": tail, "wc": wc}


def run(argv: list, stdin, fs: FileSource) -> ToolResult:
    return TOOLS[argv[0]](argv, stdin, fs)


def split_pipeline(cmdline: str):
    """Split on unquoted '|' into pipeline stages (a single stage when there is no pipe).

    Returns None for shell syntax this module does not model (`||`, `&`,
    command substitution, empty stages) so the caller leaves the line alone.
    """
    parts, cur = [], []
    in_s = in_d = False
    i, n = 0, len(cmdline)
    while i < n:
        c = cmdline[i]
        if c == "'" and not in_d:
            in_s = not in_s
        elif c == '"' and not in_s:
            in_d = not in_d
        elif c == "\\" and not in_s and i + 1 < n:
            cur.append(cmdline[i:i + 2])
            i += 2
            continue
        elif not in_s and (c == "`" or cmdline.startswith("$(", i)):
            return None
        elif c == "&" and not in_s and not in_d:
            if not (i > 0 and cmdline[i - 1] == ">") and not (i + 1 < n and cmdline[i + 1] == ">"):
                return None  # background job or `&&` (2>&1 and &> are fine)
        elif c == "|" and not in_s and not in_d:
            if i + 1 < n and cmdline[i + 1] == "|":
                return None  # `||` is a list operator, not a pipe
            parts.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    parts.append("".join(cur).strip())
    if not all(parts):
        return None
    return parts


def strip_redirects(stage: str):
    """shlex-split a stage and drop stderr redirections.

    Returns (argv, stderr_hidden) or None when the stage redirects stdout to a
    file or cannot be parsed (left for the regular routing to handle).
    """
    try:
        toks = shlex.split(stage)
    except ValueError:
        return None
    argv, hidden = [], False
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ("2>/dev/null", "2>>/dev/null"):
            hidden = True
        elif t in ("2>", "2>>") and i + 1 < len(toks) and toks[i + 1] == "/dev/null":
            hidden = True
            i += 1
        elif t == "2>&1":
            pass
        elif t.startswith(">") or t.startswith("1>") or t.startswith("&>") or t.startswith("<"):
            return None
        else:
            argv.append(t)
        i += 1
    return argv, hidden
