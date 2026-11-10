"""
bash compound commands: if/elif/else, while/until, for (list and arithmetic),
case, { list; }, ( list ), shell functions, break/continue/return.

The line is lexed and parsed here; every simple command (a leaf) is handed
back to the normal shell routing in state_manager, so nothing new is ever
executed. Loops and recursion are bounded: a loop that would run on (e.g.
`while true`) or a fork bomb ends in the "still running" state (the terminal
waits until Ctrl+C), like an endless command on a real shell.
"""

import fnmatch
import re
import shlex

import arith

HANG = "\x00__HANG__\x00"
_SENTINELS = ("\x00__HANG__\x00", "\x00__PASSWORD__\x00", "\x00__EXIT__\x00", "\x00__LINE__\x00")

MAX_ITER = 300        # loop iterations per loop
MAX_READ_ITER = 2000  # `while read` over piped or redirected lines
MAX_STEPS = 5000      # leaf commands per input line
MAX_DEPTH = 64        # nested function calls

RESERVED = {"if", "then", "elif", "else", "fi", "do", "done", "case", "esac", "while",
            "until", "for", "in", "function", "select", "{", "}", "!", "[[", "]]"}
_OPENERS = {"if", "while", "until", "case", "for", "{", "function", "select"}
_NAME = re.compile(r"^[A-Za-z_][\w.:-]*$|^:$")
_REDIR = re.compile(r"^(\d|&)?(>>|>|<)(&\d|&-)?(.*)$")


class Incomplete(Exception):
    """The line ends inside a compound command, quote or after an operator."""


class ShellSyntaxError(Exception):
    def __init__(self, token):
        super().__init__(token)
        self.token = token


# ── lexer ────────────────────────────────────────────────────────────────

class Tok:
    __slots__ = ("kind", "text", "start", "end")

    def __init__(self, kind, text, start, end):
        self.kind, self.text, self.start, self.end = kind, text, start, end

    def __repr__(self):
        return f"{self.kind}:{self.text!r}"


def _match_paren(s, i):
    """s[i] == '(' : index after its matching ')' (quote-aware) or raise."""
    depth, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = s.find("'", i + 1)
            if j == -1:
                raise Incomplete
            i = j + 1
            continue
        if c == '"':
            i = _end_dquote(s, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    raise Incomplete


def _end_dquote(s, i):
    """s[i] == '"' : index after the closing quote."""
    j = i + 1
    while j < len(s):
        c = s[j]
        if c == "\\":
            j += 2
            continue
        if c == '"':
            return j + 1
        if s.startswith("$(", j):
            j = _match_paren(s, j + 1)
            continue
        j += 1
    raise Incomplete


def lex(s: str) -> list:
    toks, i, n = [], 0, len(s)
    while i < n:
        c = s[i]
        if c in " \t":
            i += 1
            continue
        if c == "\\" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            continue
        if c == "\\" and i + 1 == n:
            raise Incomplete
        if c == "#":
            j = s.find("\n", i)
            i = n if j == -1 else j
            continue
        start = i
        if c == "\n":
            toks.append(Tok("O", "\n", i, i + 1))
            i += 1
            continue
        for op in (";;", "&&", "||", "|&", ";", "|", "(", ")"):
            if s.startswith(op, i):
                break
        else:
            op = None
        if op == "(" and s.startswith("((", i) and (not toks or toks[-1].kind == "O"
                                                   or toks[-1].text in RESERVED):
            j = _match_paren(s, i)
            toks.append(Tok("W", s[i:j], i, j))
            i = j
            continue
        if c == "&" and not s.startswith("&&", i) and not s.startswith("&>", i):
            op = "&"
        if op:
            toks.append(Tok("O", "|" if op == "|&" else op, i, i + len(op)))
            i += len(op)
            continue
        # a word
        while i < n:
            c = s[i]
            if c in " \t\n;|()":
                if c == "(" and i > start and s[i - 1] in "$<>=":
                    i = _match_paren(s, i)
                    continue
                if c == "|" and i > start and s[i - 1] == ">":
                    i += 1
                    continue
                break
            if c == "&":
                if (i > start and s[i - 1] in "<>") or s.startswith("&>", i):
                    i += 1
                    continue
                break
            if c == "\\":
                if i + 1 >= n:
                    raise Incomplete
                i += 2
                continue
            if c == "'":
                j = s.find("'", i + 1)
                if j == -1:
                    raise Incomplete
                i = j + 1
                continue
            if c == '"':
                i = _end_dquote(s, i)
                continue
            if c == "`":
                j = s.find("`", i + 1)
                if j == -1:
                    raise Incomplete
                i = j + 1
                continue
            if s.startswith("${", i):
                j = s.find("}", i)
                if j == -1:
                    raise Incomplete
                i = j + 1
                continue
            i += 1
        toks.append(Tok("W", s[start:i], start, i))
    return toks


# ── AST ──────────────────────────────────────────────────────────────────

class Node:
    redirs = ()


class Simple(Node):
    def __init__(self, toks, src):
        self.text = src[toks[0].start:toks[-1].end]
        self.first = toks[0].text


class Pipeline(Node):
    def __init__(self, cmds, negate, src):
        self.cmds, self.negate = cmds, negate


class AndOr(Node):
    def __init__(self, parts):
        self.parts = parts            # [(op|None, Pipeline)]


class List(Node):
    def __init__(self, items):
        self.items = items            # [(AndOr, background, text)]


class If(Node):
    def __init__(self, clauses, orelse):
        self.clauses, self.orelse = clauses, orelse


class While(Node):
    def __init__(self, cond, body, until):
        self.cond, self.body, self.until = cond, body, until


class For(Node):
    def __init__(self, var, words, body, arith_parts=None):
        self.var, self.words, self.body, self.arith = var, words, body, arith_parts


class Case(Node):
    def __init__(self, word, arms):
        self.word, self.arms = word, arms


class Group(Node):
    def __init__(self, body, subshell):
        self.body, self.subshell = body, subshell


class FuncDef(Node):
    def __init__(self, name, body, text):
        self.name, self.body, self.text = name, body, text


class ArithCmd(Node):
    def __init__(self, expr):
        self.expr = expr


# ── parser ───────────────────────────────────────────────────────────────

class Parser:
    def __init__(self, src):
        self.src = src
        self.t = lex(src)
        self.i = 0

    def peek(self, k=0):
        return self.t[self.i + k] if self.i + k < len(self.t) else None

    def at_word(self, *words):
        tok = self.peek()
        return tok is not None and tok.kind == "W" and tok.text in words

    def at_op(self, *ops):
        tok = self.peek()
        return tok is not None and tok.kind == "O" and tok.text in ops

    def skip_newlines(self):
        while self.at_op("\n", ";"):
            self.i += 1

    def need(self, lst):
        """bash refuses an empty condition or body (`if then fi`)."""
        if not lst.items:
            tok = self.peek()
            if tok is None:
                raise Incomplete
            raise ShellSyntaxError(tok.text)
        return lst

    def expect_word(self, word):
        self.skip_newlines()
        tok = self.peek()
        if tok is None:
            raise Incomplete
        if tok.kind != "W" or tok.text != word:
            raise ShellSyntaxError(tok.text)
        self.i += 1

    def parse(self) -> List:
        lst = self.parse_list(set(), set())
        if self.peek() is not None:
            raise ShellSyntaxError(self.peek().text)
        return lst

    def parse_list(self, end_words, end_ops) -> List:
        items = []
        while True:
            while self.at_op("\n", ";"):
                self.i += 1
            tok = self.peek()
            if tok is None:
                break
            if tok.kind == "W" and tok.text in end_words:
                break
            if tok.kind == "O" and tok.text in end_ops:
                break
            start = tok.start
            node = self.parse_and_or()
            end = self.t[self.i - 1].end
            bg = False
            if self.at_op("&"):
                bg = True
                self.i += 1
            elif self.at_op(";", "\n"):
                self.i += 1
            elif self.peek() is not None and not (
                    (self.peek().kind == "W" and self.peek().text in end_words)
                    or (self.peek().kind == "O" and self.peek().text in end_ops)):
                raise ShellSyntaxError(self.peek().text)
            items.append((node, bg, self.src[start:end]))
        return List(items)

    def parse_and_or(self) -> AndOr:
        parts = [(None, self.parse_pipeline())]
        while self.at_op("&&", "||"):
            op = self.peek().text
            self.i += 1
            while self.at_op("\n"):
                self.i += 1
            if self.peek() is None:
                raise Incomplete
            parts.append((op, self.parse_pipeline()))
        return AndOr(parts)

    def parse_pipeline(self) -> Pipeline:
        negate = False
        if self.at_word("!"):
            negate = True
            self.i += 1
        cmds = [self.parse_command()]
        while self.at_op("|"):
            self.i += 1
            while self.at_op("\n"):
                self.i += 1
            if self.peek() is None:
                raise Incomplete
            cmds.append(self.parse_command())
        return Pipeline(cmds, negate, self.src)

    def parse_command(self) -> Node:
        tok = self.peek()
        if tok is None:
            raise Incomplete
        if tok.kind == "O":
            if tok.text == "(":
                self.i += 1
                body = self.parse_list(set(), {")"})
                if self.peek() is None:
                    raise Incomplete
                self.i += 1
                return self.redirs(Group(body, True))
            raise ShellSyntaxError(tok.text)
        w = tok.text
        if w == "if":
            return self.redirs(self.parse_if())
        if w in ("while", "until"):
            self.i += 1
            cond = self.need(self.parse_list({"do"}, set()))
            self.expect_word("do")
            body = self.need(self.parse_list({"done"}, set()))
            self.expect_word("done")
            return self.redirs(While(cond, body, w == "until"))
        if w == "for":
            return self.redirs(self.parse_for())
        if w == "case":
            return self.redirs(self.parse_case())
        if w == "{":
            self.i += 1
            body = self.need(self.parse_list({"}"}, set()))
            self.expect_word("}")
            return self.redirs(Group(body, False))
        if w == "function":
            self.i += 1
            name = self.peek()
            if name is None:
                raise Incomplete
            self.i += 1
            if self.at_op("("):
                self.i += 1
                if not self.at_op(")"):
                    raise ShellSyntaxError(self.peek().text if self.peek() else "newline")
                self.i += 1
            return self.parse_funcbody(name.text, tok.start)
        if w in ("then", "elif", "else", "fi", "do", "done", "esac", "}", "in"):
            raise ShellSyntaxError(w)
        if w.startswith("((") and w.endswith("))"):
            self.i += 1
            return self.redirs(ArithCmd(w[2:-2]))
        nxt, nxt2 = self.peek(1), self.peek(2)
        if (nxt is not None and nxt.kind == "O" and nxt.text == "(" and nxt2 is not None
                and nxt2.kind == "O" and nxt2.text == ")"):
            if not _NAME.match(w):
                raise ShellSyntaxError("(")
            self.i += 3
            return self.parse_funcbody(w, tok.start)
        return self.parse_simple()

    def parse_funcbody(self, name, start):
        self.skip_newlines()
        tok = self.peek()
        if tok is None:
            raise Incomplete
        if not (tok.kind == "O" and tok.text == "(") and tok.text not in ("{", "if", "while",
                                                                         "until", "for", "case"):
            raise ShellSyntaxError(tok.text)
        body = self.parse_command()
        if not isinstance(body, (Group, If, While, For, Case)):
            raise ShellSyntaxError(self.t[self.i - 1].text)
        return FuncDef(name, body, self.src[start:self.t[self.i - 1].end])

    def parse_simple(self) -> Simple:
        toks = []
        if self.at_word("[["):
            while True:
                tok = self.peek()
                if tok is None:
                    raise Incomplete
                toks.append(tok)
                self.i += 1
                if tok.kind == "W" and tok.text == "]]":
                    break
        while True:
            tok = self.peek()
            if tok is None or tok.kind == "O":
                break
            toks.append(tok)
            self.i += 1
        return Simple(toks, self.src)

    def redirs(self, node):
        out = []
        while self.peek() is not None and self.peek().kind == "W":
            m = _REDIR.match(self.peek().text)
            if not m:
                break
            self.i += 1
            fd, op, dup, target = m.groups()
            if not dup and not target:
                if self.peek() is None or self.peek().kind != "W":
                    raise ShellSyntaxError("newline")
                target = self.peek().text
                self.i += 1
            out.append((fd or "", op, dup, target))
        node.redirs = out
        return node

    def parse_if(self):
        self.i += 1
        clauses = []
        cond = self.need(self.parse_list({"then"}, set()))
        self.expect_word("then")
        body = self.need(self.parse_list({"elif", "else", "fi"}, set()))
        clauses.append((cond, body))
        orelse = None
        while True:
            self.skip_newlines()
            tok = self.peek()
            if tok is None:
                raise Incomplete
            if tok.text == "elif":
                self.i += 1
                c = self.need(self.parse_list({"then"}, set()))
                self.expect_word("then")
                b = self.need(self.parse_list({"elif", "else", "fi"}, set()))
                clauses.append((c, b))
            elif tok.text == "else":
                self.i += 1
                orelse = self.need(self.parse_list({"fi"}, set()))
            elif tok.text == "fi":
                self.i += 1
                return If(clauses, orelse)
            else:
                raise ShellSyntaxError(tok.text)

    def parse_for(self):
        self.i += 1
        tok = self.peek()
        if tok is None:
            raise Incomplete
        if tok.text.startswith("((") and tok.text.endswith("))"):
            self.i += 1
            parts = tok.text[2:-2].split(";")
            if len(parts) != 3:
                raise ShellSyntaxError(tok.text)
            self.expect_do()
            body = self.parse_list({"done"}, set())
            self.expect_word("done")
            return For(None, None, body, parts)
        if tok.kind != "W" or not re.match(r"^[A-Za-z_]\w*$", tok.text):
            raise ShellSyntaxError(tok.text)
        var = tok.text
        self.i += 1
        words = None
        while self.at_op("\n"):
            self.i += 1
        if self.at_word("in"):
            self.i += 1
            wt = []
            while self.peek() is not None and self.peek().kind == "W":
                wt.append(self.peek())
                self.i += 1
            words = self.src[wt[0].start:wt[-1].end] if wt else ""
            if self.peek() is None:
                raise Incomplete
        self.expect_do()
        body = self.need(self.parse_list({"done"}, set()))
        self.expect_word("done")
        return For(var, words, body)

    def expect_do(self):
        self.skip_newlines()
        self.expect_word("do")

    def parse_case(self):
        self.i += 1
        tok = self.peek()
        if tok is None:
            raise Incomplete
        word = tok.text
        self.i += 1
        while self.at_op("\n"):
            self.i += 1
        self.expect_word("in")
        arms = []
        while True:
            while self.at_op("\n", ";"):
                self.i += 1
            tok = self.peek()
            if tok is None:
                raise Incomplete
            if tok.kind == "W" and tok.text == "esac":
                self.i += 1
                return Case(word, arms)
            if self.at_op("("):
                self.i += 1
            pats = []
            while True:
                tok = self.peek()
                if tok is None:
                    raise Incomplete
                if tok.kind != "W":
                    raise ShellSyntaxError(tok.text)
                pats.append(tok.text)
                self.i += 1
                if self.at_op("|"):
                    self.i += 1
                    continue
                if self.at_op(")"):
                    self.i += 1
                    break
                raise ShellSyntaxError(self.peek().text if self.peek() else "newline")
            body = self.parse_list({"esac"}, {";;"})
            arms.append((pats, body))
            if self.at_op(";;"):
                self.i += 1


# ── when to use this module ─────────────────────────────────────────────

_CLOSERS = {"then", "elif", "else", "fi", "do", "done", "esac", "}"}
_CMD_POS_AFTER = {";", "&", "&&", "||", "|", "(", ")", "\n", ";;"}
_CMD_POS_WORDS = {"then", "do", "else", "elif", "if", "while", "until", "{", "!", "}"}


def wants(cmdline: str, functions) -> bool:
    """Does this line use syntax only this module handles?"""
    if not any(w in cmdline for w in ("if", "while", "until", "case", "for", "{", "}", "function",
                                      "(", "select", "fi", "do", "esac", "then", "else"))             and not functions:
        return False
    try:
        toks = lex(cmdline)
    except Incomplete:
        return False
    prev = None
    for k, tok in enumerate(toks):
        cmd_pos = prev is None or (prev.kind == "O" and prev.text in _CMD_POS_AFTER) or \
            (prev.kind == "W" and prev.text in _CMD_POS_WORDS)
        if tok.kind == "W" and cmd_pos:
            if tok.text in _OPENERS or tok.text in _CLOSERS or tok.text in functions:
                return True
            nxt = toks[k + 1] if k + 1 < len(toks) else None
            if nxt is not None and nxt.kind == "O" and nxt.text == "(" and \
                    k + 2 < len(toks) and toks[k + 2].text == ")":
                return True
        prev = tok
    return False


def needs_more_input(cmdline: str) -> str | None:
    """How bash would continue an unfinished line, for the `> ` prompt:
    None (complete), "\\n" (join with a newline) or "" (backslash-newline)."""
    if cmdline.endswith("\\") and not cmdline.endswith("\\\\"):
        return ""
    try:
        Parser(cmdline).parse()
    except Incomplete:
        return "\n"
    except ShellSyntaxError:
        return None
    stripped = cmdline.rstrip()
    if stripped.endswith(("&&", "||")) or (stripped.endswith("|") and not stripped.endswith(">|")):
        return "\n"
    return None


# ── executor ─────────────────────────────────────────────────────────────

class _Break(Exception):
    def __init__(self, n):
        self.n = n


class _Continue(Exception):
    def __init__(self, n):
        self.n = n


class _Return(Exception):
    def __init__(self, status):
        self.status = status


class _Stop(Exception):
    """A sentinel (hang, password prompt, logout) ends the whole line."""
    def __init__(self, text):
        self.text = text


class _Exhausted(_Stop):
    """Too much work for one line (endless recursion, fork bomb): the
    terminal stops answering, like a real box that is out of processes."""
    def __init__(self):
        super().__init__(HANG)


class Env:
    """Callbacks into state_manager (set by it)."""
    def __init__(self, vfs, run, expand_words, expand_text, ctx, start_job, exists, write_file,
                 run_piped, expand_string):
        self.vfs, self.run, self.expand_words, self.expand_text = vfs, run, expand_words, expand_text
        self.ctx, self.start_job, self.exists, self.write_file = ctx, start_job, exists, write_file
        self.run_piped = run_piped    # (text, stdin) -> (out, status) | None
        self.expand_string = expand_string  # $vars, $((..)) and $(..), no splitting or globbing


def functions(vfs) -> dict:
    if not hasattr(vfs, "functions"):
        vfs.functions = {}
    return vfs.functions


class Executor:
    def __init__(self, env: Env):
        self.env = env
        self.vfs = env.vfs
        self.out = []
        self.steps = 0
        self.loop_depth = 0
        self.func_depth = 0
        self.stdin = None          # list of lines fed to `read` (pipe / < file)
        self.locals = []           # stack of {name: old value} per function call
        self.sub = 0               # >0 inside a pipeline stage or background job (a subshell)
        self.bg = 0                # >0 inside a background job

    # output
    def emit(self, text):
        if not text:
            return
        hit = next((s for s in _SENTINELS if s in text), None)
        if hit:
            raise _Stop(text)
        self.out.append(text)

    def tick(self):
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise _Exhausted()

    # lists
    def run_list(self, lst: List) -> int:
        status = 0
        for node, bg, text in lst.items:
            if bg:
                saved = self.out
                self.out = []
                self.sub += 1
                self.bg += 1
                try:
                    status = self.run_and_or(node)
                    res = "\n".join(self.out)
                except _Exhausted:
                    raise
                except _Stop as e:
                    res = "\n".join(self.out) + e.text if e.text in _SENTINELS \
                        else "\n".join(self.out + [e.text])
                finally:
                    self.out = saved
                    self.sub -= 1
                    self.bg -= 1
                if self.sub == 0:
                    self.emit_job(text, res, status)
                status = 0
            else:
                status = self.run_and_or(node)
            self.vfs.last_status = status
        return status

    def emit_job(self, text, res, status):
        line = self.env.start_job(self.vfs, text, res, status, self.env.exists)
        self.vfs.last_status = 0
        self.emit(line)

    def run_and_or(self, node: AndOr) -> int:
        status = 0
        for op, pipe in node.parts:
            if (op == "&&" and status != 0) or (op == "||" and status == 0):
                continue
            status = self.run_pipeline(pipe)
            self.vfs.last_status = status
        return status

    def is_plain(self, cmd) -> bool:
        if not isinstance(cmd, Simple):
            return False
        try:
            first = shlex.split(cmd.first)[0] if cmd.first else ""
        except ValueError:
            first = cmd.first
        return first not in functions(self.vfs) and first not in ("break", "continue", "return",
                                                                   "local", "read") \
            and not re.match(r"^[A-Za-z_]\w*=", cmd.first or "")

    def run_pipeline(self, pipe: Pipeline) -> int:
        cmds = pipe.cmds
        if len(cmds) == 1:
            status = self.run_command(cmds[0], None)
        elif all(self.is_plain(c) for c in cmds):
            text = " | ".join(c.text for c in cmds)
            status = self.leaf(text)
        else:
            data, status = None, 0
            for k, c in enumerate(cmds):
                last = k == len(cmds) - 1
                saved = self.out
                self.out = []
                self.sub += 1
                try:
                    status = self.run_command(c, data, piped=True)
                finally:
                    produced, self.out = "\n".join(self.out), saved
                    self.sub -= 1
                if last:
                    self.emit(produced)
                else:
                    data = produced
        if pipe.negate:
            status = 0 if status else 1
        return status

    # commands
    def run_command(self, cmd, stdin, piped=False) -> int:
        self.tick()
        if isinstance(cmd, Simple):
            return self.run_simple(cmd, stdin, piped)
        saved_stdin = self.stdin
        if stdin is not None:
            self.stdin = stdin.split("\n")
        target = None
        try:
            for fd, op, dup, path in cmd.redirs:
                if op == "<":
                    content, err = self.env.ctx.fs.read(path)
                    if err:
                        self.emit(f"-bash: {path}: {err}")
                        return 1
                    self.stdin = (content or "").split("\n")
                elif fd != "2" and not dup:
                    target = (path, op == ">>")
            if target:
                saved = self.out
                self.out = []
                try:
                    status = self.run_compound(cmd)
                finally:
                    produced, self.out = "\n".join(self.out), saved
                err = self.env.write_file(target[0], produced, target[1])
                if err:
                    self.emit(f"-bash: {target[0]}: {err}")
                    return 1
                return status
            return self.run_compound(cmd)
        finally:
            self.stdin = saved_stdin

    def run_compound(self, cmd) -> int:
        if isinstance(cmd, If):
            for cond, body in cmd.clauses:
                if self.run_list(cond) == 0:
                    return self.run_list(body)
            return self.run_list(cmd.orelse) if cmd.orelse else 0
        if isinstance(cmd, While):
            return self.run_while(cmd)
        if isinstance(cmd, For):
            return self.run_for(cmd)
        if isinstance(cmd, Case):
            return self.run_case(cmd)
        if isinstance(cmd, Group):
            if not cmd.subshell:
                return self.run_list(cmd.body)
            saved = (self.vfs.cwd, dict(self.vfs.shell_vars))
            try:
                return self.run_list(cmd.body)
            finally:
                self.vfs.cwd, self.vfs.shell_vars = saved
        if isinstance(cmd, FuncDef):
            functions(self.vfs)[cmd.name] = cmd
            return 0
        if isinstance(cmd, ArithCmd):
            try:
                val = arith.evaluate(self.env.expand_text(cmd.expr), self.vfs.shell_vars)
            except arith.ArithError as e:
                self.emit(f"-bash: ((: {e.text}")
                return 1
            return 0 if val else 1
        return 0

    def loop(self, body_fn) -> str:
        """Run one iteration; returns 'break', 'continue' or ''."""
        try:
            body_fn()
        except _Break as b:
            if b.n > 1:
                raise _Break(b.n - 1)
            return "break"
        except _Continue as c:
            if c.n > 1:
                raise _Continue(c.n - 1)
        return ""

    def max_iter(self) -> int:
        if self.bg:
            return 1                     # a background loop: first pass, then "running"
        return MAX_READ_ITER if self.stdin is not None else MAX_ITER

    def run_while(self, cmd: While) -> int:
        status = 0
        self.loop_depth += 1
        try:
            for _ in range(self.max_iter()):
                c = self.run_list(cmd.cond)
                if (c != 0) != cmd.until:
                    return status
                box = {}

                def body():
                    box["s"] = self.run_list(cmd.body)
                if self.loop(body) == "break":
                    return 0
                status = box.get("s", 0)
            raise _Stop(HANG)        # still looping: the terminal stays busy
        finally:
            self.loop_depth -= 1

    def run_for(self, cmd: For) -> int:
        status = 0
        self.loop_depth += 1
        try:
            if cmd.arith:
                init, cond, step = (self.env.expand_text(p) for p in cmd.arith)
                vars_ = self.vfs.shell_vars
                try:
                    if init.strip():
                        arith.evaluate(init, vars_)
                    for _ in range(self.max_iter()):
                        if cond.strip() and not arith.evaluate(cond, vars_):
                            return status
                        box = {}

                        def body():
                            box["s"] = self.run_list(cmd.body)
                        if self.loop(body) == "break":
                            return 0
                        status = box.get("s", 0)
                        if step.strip():
                            arith.evaluate(step, vars_)
                except arith.ArithError as e:
                    self.emit(f"-bash: ((: {e.text}")
                    return 1
                raise _Stop(HANG)
            if cmd.words is None:
                items = [self.vfs.shell_vars.get(str(k), "") for k in range(1, 10)
                         if self.vfs.shell_vars.get(str(k))]
            else:
                items = self.env.expand_words(cmd.words)
            for item in items[:MAX_ITER]:
                self.vfs.shell_vars[cmd.var] = item
                box = {}

                def body():
                    box["s"] = self.run_list(cmd.body)
                if self.loop(body) == "break":
                    return 0
                status = box.get("s", 0)
            return status
        finally:
            self.loop_depth -= 1

    def run_case(self, cmd: Case) -> int:
        word = self.unquote(cmd.word)
        for pats, body in cmd.arms:
            for p in pats:
                # patterns are matched, never expanded against files
                pat = self.unquote(p)
                if fnmatch.fnmatchcase(word, pat) or word == pat:
                    return self.run_list(body)
        return 0

    def unquote(self, text) -> str:
        text = self.env.expand_string(text)
        try:
            return " ".join(shlex.split(text))
        except ValueError:
            return text

    # leaves
    def run_simple(self, cmd: Simple, stdin, piped) -> int:
        try:
            words = shlex.split(cmd.text)
        except ValueError:
            words = cmd.text.split()
        prefix = {}
        while words and re.match(r"^[A-Za-z_]\w*=", words[0]) and len(words) > 1:
            k, _e, v = words.pop(0).partition("=")
            prefix[k] = v
        name = words[0] if words else ""
        if name in ("break", "continue") and self.loop_depth:
            n = words[1] if len(words) > 1 else "1"
            n = int(n) if n.isdigit() and int(n) > 0 else 1
            raise (_Break if name == "break" else _Continue)(n)
        if name == "return" and self.func_depth:
            arg = words[1] if len(words) > 1 else str(self.vfs.last_status)
            raise _Return(int(arg) & 255 if re.fullmatch(r"-?\d+", arg) else 2)
        if name == "local" and self.func_depth:
            frame = self.locals[-1]
            for w in self.env.expand_words(" ".join(shlex.quote(x) for x in words[1:])):
                var, _, val = w.partition("=")
                if re.fullmatch(r"[A-Za-z_]\w*", var):
                    frame.setdefault(var, self.vfs.shell_vars.get(var))
                    self.vfs.shell_vars[var] = val
            return 0
        if name == "read" and (self.stdin is not None or stdin is not None):
            return self.read(words, stdin, prefix.get("IFS", self.vfs.shell_vars.get("IFS")))
        if name in functions(self.vfs):
            args = self.env.expand_words(cmd.text)[1:]
            return self.call(functions(self.vfs)[name], args)
        if stdin is not None:
            # a filter after a loop or function: `done | tail -1`
            self.tick()
            res = self.env.run_piped(cmd.text, stdin)
            if res is not None:
                self.vfs.last_status = res[1]
                self.emit(res[0])
                return res[1]
        return self.leaf(cmd.text)

    def read(self, words, stdin, ifs=None) -> int:
        lines = stdin.split("\n") if stdin is not None else self.stdin
        if stdin is None and not lines:
            return 1
        if not lines or (len(lines) == 1 and lines[0] == ""):
            return 1
        line = lines.pop(0)
        names = [w for w in words[1:] if not w.startswith("-")] or ["REPLY"]
        raw = "-r" in words[1:]
        if not raw:
            line = line.replace("\\", "")
        if names == ["REPLY"]:
            self.vfs.shell_vars["REPLY"] = line
            return 0
        seps = "".join(c for c in (ifs if ifs is not None else " \t\n") if c not in " \t\n")
        if seps:
            fields = re.split("[" + re.escape(seps) + "]", line, maxsplit=len(names) - 1)
        else:
            fields = line.split(None, len(names) - 1)
        for k, n in enumerate(names):
            self.vfs.shell_vars[n] = fields[k] if k < len(fields) else ""
        return 0

    def call(self, fn: FuncDef, args) -> int:
        if self.func_depth >= MAX_DEPTH:
            raise _Exhausted()    # [verify] what a real fork bomb shows before the box stalls
        vars_ = self.vfs.shell_vars
        keys = [str(k) for k in range(1, 10)] + ["#", "@", "*"]
        saved = {k: vars_.get(k) for k in keys}
        for k in range(1, 10):
            vars_[str(k)] = args[k - 1] if k <= len(args) else ""
        vars_["#"] = str(len(args))
        vars_["@"] = vars_["*"] = " ".join(args)
        self.func_depth += 1
        self.locals.append({})
        try:
            return self.run_command(fn.body, None)
        except _Return as r:
            return r.status
        finally:
            self.func_depth -= 1
            for var, old in self.locals.pop().items():
                if old is None:
                    vars_.pop(var, None)
                else:
                    vars_[var] = old
            for k, v in saved.items():
                if v is None:
                    vars_.pop(k, None)
                else:
                    vars_[k] = v

    def leaf(self, text) -> int:
        self.tick()
        out, status = self.env.run(text)
        self.vfs.last_status = status
        self.emit(out)
        return status


def run(cmdline: str, env: Env):
    """Run a line that `wants()` this module. Returns the terminal text."""
    try:
        tree = Parser(cmdline).parse()
    except Incomplete:
        env.vfs.last_status = 2
        return "-bash: syntax error: unexpected end of file"
    except ShellSyntaxError as e:
        env.vfs.last_status = 2
        tok = "newline" if e.token == "\n" else e.token
        return f"-bash: syntax error near unexpected token `{tok}'"
    ex = Executor(env)
    try:
        status = ex.run_list(tree)
    except _Stop as s:
        if s.text in _SENTINELS:
            return "\n".join(ex.out) + s.text
        return "\n".join(ex.out + [s.text])
    except (_Break, _Continue):
        status = 0
    except _Return as r:
        status = r.status
    env.vfs.last_status = status
    return "\n".join(ex.out)
