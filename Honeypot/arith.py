"""
bash arithmetic: $((...)), ((...)) and let.

A small hand-written parser over 64-bit signed integers. Attacker text is
only tokenized and computed here; nothing is passed to Python's eval.
Variables come from (and assignments go to) the session's shell_vars.
Error texts follow bash 5.1 ("… (error token is "…")") [verify exact wording
for rarer cases].
"""

import re

_MASK = (1 << 64) - 1
_MAX_LEN = 1000          # longer expressions are refused, not parsed


class ArithError(Exception):
    def __init__(self, expr: str, msg: str, token: str):
        super().__init__(msg)
        self.text = f'{expr}: {msg} (error token is "{token}")'


def _wrap(n: int) -> int:
    n &= _MASK
    return n - (1 << 64) if n >> 63 else n


_TOKEN = re.compile(r"""\s*(?:
    (?P<num>0[xX][0-9a-fA-F]+|\d+\#[0-9a-zA-Z@_]+|\d+)
  | (?P<name>[A-Za-z_]\w*)
  | (?P<op>\*\*=?|<<=|>>=|\+\+|--|<=|>=|==|!=|&&|\|\||<<|>>|[-+*/%&|^]=|[-+*/%<>&|^!~?:=(),])
)""", re.X)

# binary operators: precedence (higher binds tighter)
_BIN = {
    ",": 1,
    "||": 4, "&&": 5, "|": 6, "^": 7, "&": 8,
    "==": 9, "!=": 9,
    "<": 10, ">": 10, "<=": 10, ">=": 10,
    "<<": 11, ">>": 11,
    "+": 12, "-": 12,
    "*": 13, "/": 13, "%": 13,
    "**": 14,
}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=", "**="}


def _tokenize(expr: str) -> list:
    toks, i = [], 0
    while i < len(expr):
        if expr[i:].strip() == "":
            break
        m = _TOKEN.match(expr, i)
        if not m or m.end() == i:
            bad = expr[i:].strip()
            raise ArithError(expr.strip(), "syntax error: invalid arithmetic operator", bad)
        kind = m.lastgroup
        toks.append((kind, m.group(kind)))
        i = m.end()
    return toks


def _parse_num(text: str, expr: str) -> int:
    if text.lower().startswith("0x"):
        return _wrap(int(text, 16))
    if "#" in text:
        base_s, digits = text.split("#", 1)
        base = int(base_s)
        if not 2 <= base <= 64:
            raise ArithError(expr, "invalid arithmetic base", text)
        val = 0
        for ch in digits:
            if ch.isdigit():
                d = int(ch)
            elif "a" <= ch <= "z":
                d = ord(ch) - 87
            elif "A" <= ch <= "Z":
                d = ord(ch) - 29 if base > 36 else ord(ch) - 55
            elif ch == "@":
                d = 62
            else:
                d = 63
            if d >= base:
                raise ArithError(expr, "value too great for base", text)
            val = val * base + d
        return _wrap(val)
    if len(text) > 1 and text.startswith("0"):
        if any(c in "89" for c in text):
            raise ArithError(expr, "value too great for base", text)
        return _wrap(int(text, 8))
    return _wrap(int(text))


class _Parser:
    def __init__(self, expr: str, variables: dict):
        self.expr = expr.strip()
        self.vars = variables
        self.toks = _tokenize(expr)
        self.i = 0

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def rest(self) -> str:
        return " ".join(t[1] for t in self.toks[self.i:]) or ""

    def operand_expected(self):
        tok = self.peek()[1]
        raise ArithError(self.expr, "syntax error: operand expected", tok or "")

    def var(self, name: str) -> int:
        raw = str(self.vars.get(name, "")).strip()
        if not raw:
            return 0
        try:
            return _wrap(int(raw, 0)) if not raw.startswith("0") or raw == "0" else _parse_num(raw, self.expr)
        except (ValueError, ArithError):
            return 0

    def parse(self) -> int:
        if not self.toks:
            return 0
        val = self.expr_(0)
        if self.i < len(self.toks):
            raise ArithError(self.expr, "syntax error in expression", self.rest())
        return val

    def expr_(self, min_prec: int) -> int:
        left = self.ternary() if min_prec <= 2 else self.unary()
        while True:
            kind, op = self.peek()
            if kind != "op" or op not in _BIN or _BIN[op] < min_prec:
                return left
            prec = _BIN[op]
            self.take()
            right = self.expr_(prec if op == "**" else prec + 1)
            left = self.apply(op, left, right)

    def ternary(self) -> int:
        cond = self.assignment()
        if self.peek() == ("op", "?"):
            self.take()
            a = self.expr_(3)
            if self.take() != ("op", ":"):
                raise ArithError(self.expr, "expected `:'", self.rest())
            b = self.expr_(3)
            return a if cond else b
        return cond

    def assignment(self) -> int:
        kind, name = self.peek()
        if kind == "name" and self.i + 1 < len(self.toks) and self.toks[self.i + 1][1] in _ASSIGN:
            self.take()
            op = self.take()[1]
            val = self.expr_(3)
            if op != "=":
                val = self.apply(op[:-1], self.var(name), val)
            self.vars[name] = str(val)
            return val
        return self.expr_(4)

    def unary(self) -> int:
        kind, tok = self.peek()
        if kind == "op" and tok in ("+", "-", "!", "~"):
            self.take()
            v = self.unary()
            return {"+": v, "-": _wrap(-v), "!": int(not v), "~": _wrap(~v)}[tok]
        if kind == "op" and tok in ("++", "--"):
            self.take()
            k2, name = self.take()
            if k2 != "name":
                self.operand_expected()
            v = _wrap(self.var(name) + (1 if tok == "++" else -1))
            self.vars[name] = str(v)
            return v
        return self.postfix()

    def postfix(self) -> int:
        kind, tok = self.take()
        if kind == "num":
            return _parse_num(tok, self.expr)
        if kind == "name":
            k2, t2 = self.peek()
            if k2 == "op" and t2 in ("++", "--"):
                self.take()
                v = self.var(tok)
                self.vars[tok] = str(_wrap(v + (1 if t2 == "++" else -1)))
                return v
            return self.var(tok)
        if (kind, tok) == ("op", "("):
            v = self.expr_(0)
            if self.take() != ("op", ")"):
                raise ArithError(self.expr, "missing `)'", self.rest())
            return v
        self.i -= 1
        self.operand_expected()

    def apply(self, op: str, a: int, b: int) -> int:
        if op in ("/", "%") and b == 0:
            raise ArithError(self.expr, "division by 0", str(b))
        if op == "**":
            if b < 0:
                raise ArithError(self.expr, "exponent less than 0", str(b))
            return _wrap(pow(a, b, 1 << 64))
        if op == "/":
            q = abs(a) // abs(b)
            return _wrap(q if (a < 0) == (b < 0) else -q)
        if op == "%":
            r = abs(a) % abs(b)
            return _wrap(-r if a < 0 else r)
        return _wrap({
            "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
            "<<": lambda: a << (b & 63), ">>": lambda: a >> (b & 63),
            "&": lambda: a & b, "|": lambda: a | b, "^": lambda: a ^ b,
            "<": lambda: int(a < b), ">": lambda: int(a > b),
            "<=": lambda: int(a <= b), ">=": lambda: int(a >= b),
            "==": lambda: int(a == b), "!=": lambda: int(a != b),
            "&&": lambda: int(bool(a) and bool(b)), "||": lambda: int(bool(a) or bool(b)),
            ",": lambda: b,
        }[op]())


def evaluate(expr: str, variables: dict) -> int:
    """Value of a bash arithmetic expression. Raises ArithError (`.text` is
    bash's message without the leading "-bash: ")."""
    if len(expr) > _MAX_LEN:
        raise ArithError(expr[:40], "expression too long", expr[:20])
    return _Parser(expr, variables).parse()


def _find_arith_end(s: str, start: int) -> int:
    """Index just after the `))` closing `$((` whose body starts at `start`."""
    depth, i = 0, start
    while i < len(s) - 1:
        c = s[i]
        if c == "(":
            depth += 1
        elif c == ")":
            if depth == 0 and s[i + 1] == ")":
                return i + 2
            depth -= 1
        i += 1
    return -1


def expand(cmdline: str, variables: dict):
    """Replace $((...)) outside single quotes. Returns (line, error_text|None)."""
    if "$((" not in cmdline:
        return cmdline, None
    out, i, in_s = [], 0, False
    while i < len(cmdline):
        c = cmdline[i]
        if c == "'" :
            in_s = not in_s
        if not in_s and cmdline.startswith("$((", i):
            end = _find_arith_end(cmdline, i + 3)
            if end != -1:
                body = cmdline[i + 3:end - 2]
                try:
                    out.append(str(evaluate(body, variables)))
                except ArithError as e:
                    return cmdline, e.text
                i = end
                continue
        out.append(c)
        i += 1
    return "".join(out), None
