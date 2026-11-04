"""
A small awk (gawk 5.1 messages) over VFS text.

Covers what attackers type in one-liners: -F, -v, BEGIN/END, patterns
(comparisons, /regex/, $n ~ /re/, &&, ||, !), print / printf with field
references, NR/NF/FS/OFS, assignments, if/else, `next`, and the common
built-ins (length, substr, index, tolower, toupper, split, sprintf).
Anything outside that gets gawk's syntax-error text, never a crash.
"""

import re

import text_tools


class AwkError(Exception):
    def __init__(self, msg, pos=0):
        super().__init__(msg)
        self.pos = pos


class _Next(Exception):
    pass


class _Exit(Exception):
    pass


_TOKEN = re.compile(r"""
    (?P<ws>[ \t]+|\\\n)
  | (?P<nl>[\n;])
  | (?P<num>\d+\.?\d*(?:[eE][+-]?\d+)?|\.\d+)
  | (?P<str>"(?:[^"\\]|\\.)*")
  | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>\+\+|--|\+=|-=|\*=|/=|%=|==|!=|>=|<=|!~|&&|\|\||[-+*/%!<>=~$(){},?:\[\]])
""", re.X)

_KEYWORDS = {"BEGIN", "END", "print", "printf", "if", "else", "next", "exit",
             "getline", "while", "for", "in", "delete", "function", "return"}
_BUILTINS = {"length", "substr", "index", "tolower", "toupper", "split",
             "sprintf", "int", "gsub", "sub", "match"}


def _tokenize(src: str):
    toks, i = [], 0
    prev = None
    while i < len(src):
        c = src[i]
        if c == "/" and (prev is None or prev[0] in ("op", "nl") and prev[1] not in (")", "]")
                         or prev[0] == "kw"):
            j = i + 1
            while j < len(src) and src[j] != "/":
                j += 2 if src[j] == "\\" else 1
            if j >= len(src):
                raise AwkError("unterminated regexp", i)
            prev = ("re", src[i + 1:j], i)
            toks.append(prev)
            i = j + 1
            continue
        if c == "#":
            while i < len(src) and src[i] != "\n":
                i += 1
            continue
        m = _TOKEN.match(src, i)
        if not m:
            raise AwkError(f"invalid char '{c}' in expression", i)
        kind = m.lastgroup
        text = m.group()
        i = m.end()
        if kind == "ws":
            continue
        if kind == "name" and text in _KEYWORDS:
            kind = "kw"
        prev = (kind, text, m.start())
        toks.append(prev)
    toks.append(("eof", "", len(src)))
    return toks


# ── parser: builds nested tuples ──────────────────────────────────────────

class _Parser:
    def __init__(self, src):
        self.t = _tokenize(src)
        self.i = 0

    def peek(self, k=0):
        return self.t[min(self.i + k, len(self.t) - 1)]

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def accept(self, text):
        if self.peek()[1] == text and self.peek()[0] in ("op", "kw", "nl"):
            return self.take()
        return None

    def expect(self, text):
        tok = self.accept(text)
        if tok is None:
            self.error()
        return tok

    def error(self, tok=None):
        tok = tok or self.peek()
        if tok[0] == "eof":
            raise AwkError("unexpected newline or end of string", tok[2])
        raise AwkError("syntax error", tok[2])

    def skip_nl(self):
        while self.peek()[0] == "nl":
            self.take()

    def program(self):
        items = []
        self.skip_nl()
        while self.peek()[0] != "eof":
            if self.accept("BEGIN"):
                items.append(("BEGIN", None, self.block()))
            elif self.accept("END"):
                items.append(("END", None, self.block()))
            else:
                pat = None
                if self.peek()[1] != "{":
                    pat = self.expr()
                body = self.block() if self.peek()[1] == "{" else None
                items.append(("MAIN", pat, body))
            self.skip_nl()
        return items

    def block(self):
        self.expect("{")
        stmts = []
        self.skip_nl()
        while not self.accept("}"):
            if self.peek()[0] == "eof":
                self.error()
            stmts.append(self.stmt())
            self.skip_nl()
        return ("block", stmts)

    def stmt(self):
        tok = self.peek()
        if tok[1] == "{":
            return self.block()
        if self.accept("print") or self.accept("printf"):
            kind = self.t[self.i - 1][1]
            args = []
            if self.peek()[1] == "(" and self._paren_list_follows():
                self.take()
                args = self.exprlist(no_gt=False)
                self.expect(")")
            elif self.peek()[0] not in ("nl", "eof") and self.peek()[1] not in ("}", ">", ">>"):
                args = self.exprlist(no_gt=True)
            dest = None
            if self.peek()[1] == ">":
                self.take()
                append = bool(self.accept(">"))
                dest = (self.primary(), append)
            return (kind, args, dest)
        if self.accept("next"):
            return ("next",)
        if self.accept("exit"):
            return ("exit",)
        if self.accept("if"):
            self.expect("(")
            cond = self.expr()
            self.expect(")")
            self.skip_nl()
            then = self.stmt()
            self._end_simple()
            other = None
            save = self.i
            self.skip_nl()
            if self.accept("else"):
                self.skip_nl()
                other = self.stmt()
            else:
                self.i = save
            return ("if", cond, then, other)
        if tok[0] == "kw":
            raise AwkError("syntax error", tok[2])
        return ("expr", self.expr())

    def _end_simple(self):
        if self.peek()[1] == ";":
            self.take()

    def _paren_list_follows(self):
        # print (a, b) vs print (a) b — find matching ')' and look after it.
        depth, j = 0, self.i
        while j < len(self.t):
            v = self.t[j][1]
            if v == "(":
                depth += 1
            elif v == ")":
                depth -= 1
                if depth == 0:
                    nxt = self.t[j + 1]
                    return nxt[0] in ("nl", "eof") or nxt[1] in ("}", ">")
            j += 1
        return False

    def exprlist(self, no_gt):
        args = [self.expr(no_gt)]
        while self.accept(","):
            self.skip_nl()
            args.append(self.expr(no_gt))
        return args

    def expr(self, no_gt=False):
        return self.ternary(no_gt)

    def ternary(self, no_gt):
        cond = self.assign(no_gt)
        if self.accept("?"):
            a = self.ternary(no_gt)
            self.expect(":")
            b = self.ternary(no_gt)
            return ("?:", cond, a, b)
        return cond

    def assign(self, no_gt):
        left = self.or_(no_gt)
        op = self.peek()[1]
        if op in ("=", "+=", "-=", "*=", "/=", "%=") and left[0] in ("var", "field", "index"):
            self.take()
            return ("assign", op, left, self.assign(no_gt))
        return left

    def or_(self, no_gt):
        left = self.and_(no_gt)
        while self.accept("||"):
            self.skip_nl()
            left = ("||", left, self.and_(no_gt))
        return left

    def and_(self, no_gt):
        left = self.in_(no_gt)
        while self.accept("&&"):
            self.skip_nl()
            left = ("&&", left, self.in_(no_gt))
        return left

    def in_(self, no_gt):
        return self.match(no_gt)

    def match(self, no_gt):
        left = self.compare(no_gt)
        while self.peek()[1] in ("~", "!~") and self.peek()[0] == "op":
            op = self.take()[1]
            left = (op, left, self.compare(no_gt))
        return left

    def compare(self, no_gt):
        left = self.concat(no_gt)
        op = self.peek()[1]
        if self.peek()[0] == "op" and op in ("==", "!=", "<", "<=", ">=") or (op == ">" and not no_gt):
            self.take()
            return ("cmp", op, left, self.concat(no_gt))
        return left

    def _starts_primary(self):
        kind, text, _ = self.peek()
        if kind in ("num", "str", "name", "re"):
            return True
        return kind == "op" and text in ("$", "(", "!", "-", "+") and text not in ("-", "+")

    def concat(self, no_gt):
        left = self.additive()
        while self._starts_primary() and self.peek()[1] != "!":
            left = ("concat", left, self.additive())
        return left

    def additive(self):
        left = self.mul()
        while self.peek()[0] == "op" and self.peek()[1] in ("+", "-"):
            op = self.take()[1]
            left = ("arith", op, left, self.mul())
        return left

    def mul(self):
        left = self.unary()
        while self.peek()[0] == "op" and self.peek()[1] in ("*", "/", "%"):
            op = self.take()[1]
            left = ("arith", op, left, self.unary())
        return left

    def unary(self):
        if self.accept("!"):
            return ("not", self.unary())
        if self.accept("-"):
            return ("neg", self.unary())
        if self.accept("+"):
            return ("arith", "+", ("num", 0.0), self.unary())
        if self.peek()[1] in ("++", "--"):
            op = self.take()[1]
            target = self.unary()
            return ("assign", "+=" if op == "++" else "-=", target, ("num", 1.0))
        node = self.primary()
        if self.peek()[1] in ("++", "--") and node[0] in ("var", "field", "index"):
            op = self.take()[1]
            return ("post", op, node)
        return node

    def primary(self):
        kind, text, pos = self.take()
        if kind == "num":
            return ("num", float(text))
        if kind == "str":
            return ("str", _unescape(text[1:-1]))
        if kind == "re":
            return ("re", text)
        if text == "$" and kind == "op":
            return ("field", self.primary_for_field())
        if text == "(" and kind == "op":
            e = self.expr()
            self.expect(")")
            return e
        if kind == "name":
            if text in _BUILTINS:
                args = []
                if self.accept("("):
                    if not self.accept(")"):
                        args = self.exprlist(no_gt=False)
                        self.expect(")")
                return ("call", text, args)
            if self.accept("["):
                key = self.expr()
                self.expect("]")
                return ("index", text, key)
            return ("var", text)
        self.error((kind, text, pos))

    def primary_for_field(self):
        if self.peek()[1] in ("++", "--", "-"):
            return self.unary()
        return self.primary()


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "\\": "\\", '"': '"', "/": "/"}.get(m.group(1), "\\" + m.group(1)), s)


# ── interpreter ──────────────────────────────────────────────────────────

_NUMERIC = re.compile(r"^\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?\s*$")


class _Str(str):
    """A field value: compares numerically when it looks like a number."""


def _num(v) -> float:
    if isinstance(v, float):
        return v
    m = re.match(r"\s*[-+]?(\d+\.?\d*|\.\d+)([eE][-+]?\d+)?", v)
    return float(m.group()) if m else 0.0


def _fmt_num(v: float, convfmt="%.6g") -> str:
    if v == int(v) and abs(v) < 1e16:
        return str(int(v))
    return convfmt % v


def _str(v) -> str:
    return _fmt_num(v) if isinstance(v, float) else v


def _truth(v) -> bool:
    if isinstance(v, float):
        return v != 0
    if isinstance(v, _Str) and _NUMERIC.match(v):
        return _num(v) != 0
    return v != ""


def _regex(pat: str):
    return re.compile(text_tools._posix_to_python(pat, True))


class _Interp:
    def __init__(self, items, fs, assigns, write_file):
        self.items = items
        self.vars = {"FS": fs, "OFS": " ", "ORS": "\n", "NR": 0.0, "NF": 0.0,
                     "FNR": 0.0, "RS": "\n", "SUBSEP": "\x1c", "FILENAME": ""}
        self.vars.update(assigns)
        self.arrays = {}
        self.fields = [""]
        self.out = []
        self.write_file = write_file
        self.files = {}

    # fields
    def set_record(self, line):
        self.fields = [_Str(line)] + [_Str(f) for f in self.split(line, self.vars["FS"])]
        self.vars["NF"] = float(len(self.fields) - 1)

    def split(self, line, fs):
        fs = _str(fs)
        if fs == " ":
            return line.split()
        if len(fs) == 1 and fs != "\\":
            return line.split(fs) if line else []
        return re.split(text_tools._posix_to_python(fs, True), line) if line else []

    def get_field(self, n):
        n = int(_num(n))
        if n < 0:
            raise AwkError(f"attempt to access field {n}")
        return self.fields[n] if n < len(self.fields) else _Str("")

    def set_field(self, n, v):
        n = int(_num(n))
        if n == 0:
            self.set_record(_str(v))
            return
        while len(self.fields) <= n:
            self.fields.append(_Str(""))
        self.fields[n] = _Str(_str(v))
        self.vars["NF"] = float(len(self.fields) - 1)
        self.fields[0] = _Str(_str(self.vars["OFS"]).join(self.fields[1:]))

    # evaluation
    def ev(self, n):
        k = n[0]
        if k == "num":
            return n[1]
        if k == "str":
            return n[1]
        if k == "re":
            return 1.0 if _regex(n[1]).search(self.fields[0]) else 0.0
        if k == "field":
            return self.get_field(self.ev(n[1]))
        if k == "var":
            v = self.vars.get(n[1], "")
            if n[1] == "NF":
                return float(len(self.fields) - 1)
            return v
        if k == "index":
            return self.arrays.get(n[1], {}).get(_str(self.ev(n[2])), "")
        if k == "concat":
            return _str(self.ev(n[1])) + _str(self.ev(n[2]))
        if k == "arith":
            a, b = _num(self.ev(n[2])), _num(self.ev(n[3]))
            op = n[1]
            if op in ("/", "%") and b == 0:
                raise AwkError("division by zero attempted")
            return {"+": a + b, "-": a - b, "*": a * b, "/": a / b if b else 0.0,
                    "%": (a - b * int(a / b)) if b else 0.0}[op]
        if k == "neg":
            return -_num(self.ev(n[1]))
        if k == "not":
            return 0.0 if _truth(self.ev(n[1])) else 1.0
        if k == "&&":
            return 1.0 if _truth(self.ev(n[1])) and _truth(self.ev(n[2])) else 0.0
        if k == "||":
            return 1.0 if _truth(self.ev(n[1])) or _truth(self.ev(n[2])) else 0.0
        if k in ("~", "!~"):
            s = _str(self.ev(n[1]))
            r = n[2][1] if n[2][0] == "re" else _str(self.ev(n[2]))
            hit = bool(_regex(r).search(s))
            return 1.0 if hit == (k == "~") else 0.0
        if k == "cmp":
            return 1.0 if self.compare(n[1], self.ev(n[2]), self.ev(n[3])) else 0.0
        if k == "?:":
            return self.ev(n[2]) if _truth(self.ev(n[1])) else self.ev(n[3])
        if k == "assign":
            return self.assign(n[1], n[2], self.ev(n[3]))
        if k == "post":
            old = _num(self.ev(n[2]))
            self.assign("+=" if n[1] == "++" else "-=", n[2], 1.0)
            return old
        if k == "call":
            return self.call(n[1], n[2])
        raise AwkError("syntax error")

    def compare(self, op, a, b):
        def numeric(v):
            return isinstance(v, float) or (isinstance(v, _Str) and bool(_NUMERIC.match(v)))
        if numeric(a) and numeric(b):
            x, y = _num(a), _num(b)
        else:
            x, y = _str(a), _str(b)
        return {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y,
                ">": x > y, ">=": x >= y}[op]

    def assign(self, op, target, value):
        if op != "=":
            cur = _num(self.ev(target))
            value = {"+=": cur + _num(value), "-=": cur - _num(value),
                     "*=": cur * _num(value), "/=": cur / _num(value) if _num(value) else 0.0,
                     "%=": cur % _num(value) if _num(value) else 0.0}[op]
        if target[0] == "field":
            self.set_field(self.ev(target[1]), value)
        elif target[0] == "index":
            self.arrays.setdefault(target[1], {})[_str(self.ev(target[2]))] = value
        else:
            self.vars[target[1]] = value
        return value

    def call(self, name, args):
        vals = [self.ev(a) for a in args] if name not in ("split", "gsub", "sub") else None
        if name == "length":
            return float(len(_str(vals[0]) if vals else self.fields[0]))
        if name == "substr":
            s = _str(vals[0])
            start = int(round(_num(vals[1]))) if len(vals) > 1 else 1
            length = int(round(_num(vals[2]))) if len(vals) > 2 else len(s)
            begin = max(start, 1)
            end = start + length
            return s[begin - 1:max(end - 1, begin - 1)]
        if name == "index":
            return float(_str(vals[0]).find(_str(vals[1])) + 1)
        if name == "tolower":
            return _str(vals[0]).lower()
        if name == "toupper":
            return _str(vals[0]).upper()
        if name == "int":
            return float(int(_num(vals[0])))
        if name == "sprintf":
            return _printf(_str(vals[0]), vals[1:])
        if name == "split":
            s = _str(self.ev(args[0]))
            sep = _str(self.ev(args[2])) if len(args) > 2 else self.vars["FS"]
            parts = self.split(s, sep)
            self.arrays[args[1][1]] = {str(i + 1): _Str(p) for i, p in enumerate(parts)}
            return float(len(parts))
        if name in ("gsub", "sub"):
            r = args[0][1] if args[0][0] == "re" else _str(self.ev(args[0]))
            repl = _str(self.ev(args[1])).replace("\\&", "\x00").replace("&", "\\g<0>").replace("\x00", "&")
            target = args[2] if len(args) > 2 else ("field", ("num", 0.0))
            s = _str(self.ev(target))
            new, count = _regex(r).subn(repl, s, count=0 if name == "gsub" else 1)
            self.assign("=", target, new)
            return float(count)
        if name == "match":
            m = _regex(_str(vals[1])).search(_str(vals[0]))
            self.vars["RSTART"] = float(m.start() + 1) if m else 0.0
            self.vars["RLENGTH"] = float(len(m.group())) if m else -1.0
            return self.vars["RSTART"]
        raise AwkError("syntax error")

    def exec(self, s):
        k = s[0]
        if k == "block":
            for st in s[1]:
                self.exec(st)
        elif k == "expr":
            self.ev(s[1])
        elif k in ("print", "printf"):
            if k == "print":
                vals = [self.ev(a) for a in s[1]] if s[1] else [self.fields[0]]
                text = _str(self.vars["OFS"]).join(
                    _fmt_num(v, _str(self.vars.get("OFMT", "%.6g"))) if isinstance(v, float) else v
                    for v in vals) + _str(self.vars["ORS"])
            else:
                if not s[1]:
                    raise AwkError("printf: no format")
                vals = [self.ev(a) for a in s[1]]
                text = _printf(_str(vals[0]), vals[1:])
            if s[2]:
                path = _str(self.ev(s[2][0]))
                self.files.setdefault(path, [s[2][1], ""])
                self.files[path][1] += text
            else:
                self.out.append(text)
        elif k == "next":
            raise _Next()
        elif k == "exit":
            raise _Exit()
        elif k == "if":
            if _truth(self.ev(s[1])):
                self.exec(s[2])
            elif s[3] is not None:
                self.exec(s[3])

    def run(self, inputs):
        """inputs: list of (filename, text)."""
        try:
            for kind, _p, body in self.items:
                if kind == "BEGIN":
                    self.exec(body)
            if any(k != "BEGIN" for k, _p, _b in self.items):
                for fname, text in inputs:
                    self.vars["FILENAME"] = fname
                    self.vars["FNR"] = 0.0
                    for line in text_tools._lines(text):
                        self.vars["NR"] += 1
                        self.vars["FNR"] += 1
                        self.set_record(line)
                        try:
                            for kind, pat, body in self.items:
                                if kind != "MAIN":
                                    continue
                                if pat is None or _truth(self.ev(pat)):
                                    if body is None:
                                        self.out.append(self.fields[0] + _str(self.vars["ORS"]))
                                    else:
                                        self.exec(body)
                        except _Next:
                            continue
            for kind, _p, body in self.items:
                if kind == "END":
                    self.exec(body)
        except _Exit:
            pass
        for path, (append, text) in self.files.items():
            self.write_file(path, text, append)
        return "".join(self.out)


def _printf(fmt: str, vals) -> str:
    out, i, vi = [], 0, 0
    while i < len(fmt):
        c = fmt[i]
        if c != "%":
            out.append(c)
            i += 1
            continue
        m = re.match(r"%([-+ #0]*)(\d+|\*)?(?:\.(\d+))?([a-zA-Z%])", fmt[i:])
        if not m:
            out.append(c)
            i += 1
            continue
        flags, width, prec, conv = m.groups()
        i += m.end()
        if conv == "%":
            out.append("%")
            continue
        v = vals[vi] if vi < len(vals) else ""
        vi += 1
        spec = "%" + flags + (width or "") + ("." + prec if prec is not None else "")
        if conv in "di":
            out.append((spec + "d") % int(_num(v)))
        elif conv in "eEfgGxXoc":
            if conv == "c":
                s = _str(v)
                out.append((spec + "s") % (chr(int(_num(v))) if isinstance(v, float) else s[:1]))
            elif conv in "xXo":
                out.append((spec + conv) % int(_num(v)))
            else:
                out.append((spec + conv) % _num(v))
        else:
            out.append((spec + "s") % _str(v))
    return "".join(out)


def _syntax_error(prog: str, err: AwkError) -> str:
    line = prog.split("\n")[0]
    caret = " " * min(err.pos, len(line)) + "^ "
    return f"awk: cmd. line:1: {line}\nawk: cmd. line:1: {caret}{err}"


_USAGE = ("Usage: awk [POSIX or GNU style options] -f progfile [--] file ...\n"
          "Usage: awk [POSIX or GNU style options] [--] 'program' file ...")  # [verify] first lines of gawk usage


def run(argv, stdin, read, write_file):
    """read(path) -> (text, errno); write_file(path, text, append). Returns (out, err, status, hang)."""
    fs, assigns, prog, files = " ", {}, None, []
    i = 1
    while i < len(argv):
        a = argv[i]
        if prog is None and a.startswith("-") and a != "-" and len(a) > 1:
            if a == "--":
                i += 1
                if i < len(argv):
                    prog = argv[i]
            elif a.startswith("-F"):
                v = a[2:] if len(a) > 2 else (argv[i + 1] if i + 1 < len(argv) else None)
                if v is None:
                    return "", "awk: option requires an argument -- F\n" + _USAGE, 2, False
                if len(a) == 2:
                    i += 1
                fs = "\t" if v == "t" else _unescape(v)
            elif a.startswith("-v"):
                v = a[2:] if len(a) > 2 else (argv[i + 1] if i + 1 < len(argv) else "")
                if len(a) == 2:
                    i += 1
                name, _, val = v.partition("=")
                assigns[name] = _Str(_unescape(val))
            else:
                return "", f"awk: not an option: {a}\n" + _USAGE, 2, False  # [verify]
        elif prog is None:
            prog = a
        else:
            files.append(a)
        i += 1
    if prog is None:
        return "", _USAGE, 2, False
    try:
        items = _Parser(prog).program()
    except AwkError as e:
        return "", _syntax_error(prog, e), 1, False

    inputs, errors = [], []
    for f in files:
        if "=" in f and re.match(r"^[A-Za-z_]\w*=", f):
            continue
        if f == "-":
            inputs.append(("-", stdin or ""))
            continue
        text, e = read(f)
        if e:
            errors.append(f"awk: fatal: cannot open file `{f}' for reading: {e}")
            break
        inputs.append((f, text))
    needs_input = any(k != "BEGIN" for k, _p, _b in items)
    if not files and needs_input:
        if stdin is None:
            return "", "", 0, True
        inputs.append(("", stdin))
    interp = _Interp(items, fs, assigns, write_file)
    try:
        out = interp.run(inputs)
    except AwkError as e:
        return interp and "".join(interp.out), f"awk: cmd. line:1: fatal: {e}", 2, False
    return out, "\n".join(errors), 2 if errors else 0, False
