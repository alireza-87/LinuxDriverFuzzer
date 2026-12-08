"""Kconfig dependency resolution for "enable this driver as a module".

`scripts/config --module FOO` followed by `olddefconfig` silently drops FOO
when its dependencies are off (e.g. every Bluetooth driver sits in a
`menu ... depends on BT`). This module reads the Kconfig tree, collects each
symbol's full dependency expression (its own `depends on` plus enclosing
`if`/`menu`/`menuconfig` blocks and the blocks around the `source` lines that
lead to its file) and works out which symbols must be switched on.

It is a deliberately small parser: it understands what dependency resolution
needs (config/menuconfig/choice entries, depends on, if/endif, menu/endmenu,
source with $(SRCARCH)), not the whole language. kconfiglib would be the
library for this, but it is unmaintained and cannot parse current kernels.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_TOK = re.compile(r"\s*(\|\||&&|!=|<=|>=|[!()=<>]|\"[^\"]*\"|'[^']*'|[A-Za-z0-9_.$-]+)")


@dataclass
class Sym:
    name: str
    type: str = ""                                   # bool | tristate | int | hex | string
    deps: list[str] = field(default_factory=list)    # one expression per definition (ANDed inside)
    has_prompt: bool = False


def _tokens(expr: str) -> list[str]:
    out, i = [], 0
    while i < len(expr):
        m = _TOK.match(expr, i)
        if not m:
            break
        out.append(m.group(1))
        i = m.end()
    return out


class _Expr:
    """Recursive-descent evaluator over y/m/n with a "fix" mode that reports
    which symbols must be enabled to make the expression true."""

    def __init__(self, toks: list[str], val):
        self.t, self.i, self.val = toks, 0, val

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    # each parse_* returns a node: ("or", a, b) | ("and", a, b) | ("not", a) | ("sym", name) | ("cmp", op, a, b) | ("const", v)
    def parse(self):
        node = self.parse_or()
        return node

    def parse_or(self):
        a = self.parse_and()
        while self.peek() == "||":
            self.take()
            a = ("or", a, self.parse_and())
        return a

    def parse_and(self):
        a = self.parse_not()
        while self.peek() == "&&":
            self.take()
            a = ("and", a, self.parse_not())
        return a

    def parse_not(self):
        if self.peek() == "!":
            self.take()
            return ("not", self.parse_not())
        return self.parse_atom()

    def parse_atom(self):
        tok = self.take()
        if tok == "(":
            node = self.parse_or()
            if self.peek() == ")":
                self.take()
            return node
        a = ("sym", tok)
        if self.peek() in ("=", "!=", "<", ">", "<=", ">="):
            op = self.take()
            b = ("sym", self.take())
            return ("cmp", op, a, b)
        return a


_RANK = {"n": 0, "m": 1, "y": 2}


def _value(node, val) -> str:
    kind = node[0]
    if kind == "sym":
        name = node[1].strip("\"'")
        if name in ("y", "m", "n"):
            return name
        return val(name)
    if kind == "not":
        return {"y": "n", "m": "m", "n": "y"}[_value(node[1], val)]
    if kind == "and":
        return min(_value(node[1], val), _value(node[2], val), key=_RANK.get)
    if kind == "or":
        return max(_value(node[1], val), _value(node[2], val), key=_RANK.get)
    if kind == "cmp":
        a, b = _value(node[2], val), _value(node[3], val)
        res = {"=": a == b, "!=": a != b}.get(node[1], False)
        return "y" if res else "n"
    return "n"


def _fixes(node, val, can=lambda n: True) -> list[str] | None:
    """Symbols that, enabled, make `node` true; None if that needs disabling
    something, or a symbol `can` rejects (e.g. not defined for this arch:
    `ARCH_MEDIATEK || COMPILE_TEST` on x86 takes COMPILE_TEST)."""
    if _value(node, val) != "n":
        return []
    kind = node[0]
    if kind == "sym":
        name = node[1].strip("\"'")
        return None if name in ("n",) or not can(name) else [name]
    if kind == "and":
        a, b = _fixes(node[1], val, can), _fixes(node[2], val, can)
        return None if a is None or b is None else a + b
    if kind == "or":
        opts = [f for f in (_fixes(node[1], val, can), _fixes(node[2], val, can)) if f is not None]
        return min(opts, key=len) if opts else None
    return None   # "not X" / comparisons: would need disabling or a specific value


class Kconfig:
    def __init__(self, srctree: Path, srcarch: str):
        self.root, self.srcarch = Path(srctree), srcarch
        self.syms: dict[str, Sym] = {}
        self._parse(self.root / "Kconfig", [])

    # ------------------------------------------------------------- parsing
    def _path(self, rel: str) -> Path:
        rel = rel.replace("$(SRCARCH)", self.srcarch).replace("$SRCARCH", self.srcarch)
        return self.root / rel

    def _parse(self, file: Path, outer: list[str]) -> None:
        if not file.is_file():
            return
        lines = file.read_text(errors="replace").replace("\\\n", " ").splitlines()
        stack: list[tuple[str, str | None]] = []   # (kind, expr) for if / menu blocks
        cur: Sym | None = None
        cur_deps: list[str] = []
        pending_menu = False
        in_help, help_indent = False, 0

        def flush():
            nonlocal cur, cur_deps
            if cur is not None:
                ctx = outer + [e for _, e in stack if e]
                cur.deps.append(" && ".join(f"({e})" for e in ctx + cur_deps) or "y")
            cur, cur_deps = None, []

        for raw in lines:
            if in_help:
                if raw.strip() == "" or (len(raw) - len(raw.lstrip())) > help_indent or raw.startswith("\t\t") \
                        or raw.startswith("\t  "):
                    continue
                in_help = False
            line = raw.split("#", 1)[0].strip() if not raw.strip().startswith(("prompt", "bool", "tristate")) \
                else raw.strip()
            if not line:
                continue
            word, _, rest = line.partition(" ")
            rest = rest.strip()
            if word in ("config", "menuconfig"):
                flush()
                pending_menu = False
                cur = self.syms.setdefault(rest, Sym(rest))
            elif word in ("help", "---help---"):
                in_help, help_indent = True, len(raw) - len(raw.lstrip())
            elif word == "depends" and rest.startswith("on "):
                expr = rest[3:].strip()
                if cur is not None:
                    cur_deps.append(expr)
                elif pending_menu and stack:
                    kind, e = stack[-1]
                    stack[-1] = (kind, f"({e}) && ({expr})" if e else expr)
            elif word in ("bool", "tristate", "int", "hex", "string", "def_bool", "def_tristate"):
                if cur is not None:
                    cur.type = word.replace("def_", "")
                    if word in ("bool", "tristate", "int", "hex", "string") and rest.startswith(('"', "'")):
                        cur.has_prompt = True
            elif word == "prompt":
                if cur is not None:
                    cur.has_prompt = True
            elif word == "if":
                flush()
                stack.append(("if", rest))
            elif word == "endif":
                flush()
                if stack:
                    stack.pop()
            elif word == "menu":
                flush()
                stack.append(("menu", None))
                pending_menu = True
            elif word == "endmenu":
                flush()
                if stack:
                    stack.pop()
            elif word == "choice":
                flush()
                stack.append(("choice", None))
                pending_menu = True
            elif word == "endchoice":
                flush()
                if stack:
                    stack.pop()
            elif word in ("source", "rsource", "osource", "orsource"):
                flush()
                pending_menu = False
                rel = rest.strip("\"'")
                target = (file.parent / rel) if word.startswith(("r", "or")) else self._path(rel)
                self._parse(target, outer + [e for _, e in stack if e])
            elif word in ("comment", "mainmenu"):
                flush()
                pending_menu = False
        flush()

    # ------------------------------------------------------------- resolving
    def resolve(self, targets: list[str], config: dict[str, str]) -> tuple[list[tuple[str, str]], list[str]]:
        """-> ([(SYM, 'y'|'m')] to enable, dependencies first), [problems]."""
        val = lambda n: config.get(n, "n")
        plan: dict[str, str] = {}
        problems: list[str] = []
        seen: set[str] = set()

        def cur(n):  # value with the plan applied
            return plan.get(n) or val(n)

        def visit(name: str, depth: int = 0) -> None:
            if name in seen or depth > 25:
                return
            seen.add(name)
            s = self.syms.get(name)
            if s is None:
                problems.append(f"{name}: not defined in Kconfig")
                return
            best: list[str] | None = None
            for d in s.deps:   # any definition whose dependencies can be met
                node = _Expr(_tokens(d), cur).parse()
                f = _fixes(node, cur, lambda n: n in self.syms)
                if f is not None and (best is None or len(f) < len(best)):
                    best = f
            if best is None:
                problems.append(f"{name}: depends on {' | '.join(s.deps)} (needs a symbol disabled or a value)")
                return
            for dep in best:
                visit(dep, depth + 1)
                ds = self.syms.get(dep)
                if ds is not None and cur(dep) == "n":
                    if not ds.has_prompt:
                        problems.append(f"{dep}: has no prompt (only enabled by select)")
                    plan[dep] = "m" if ds.type == "tristate" else "y"
            if depth > 0 and cur(name) == "n" and name not in plan:
                plan[name] = "m" if s.type == "tristate" else "y"

        for t in targets:
            visit(t)
        order = [(k, v) for k, v in plan.items() if k not in targets]
        return order, problems


def read_config(path: Path) -> dict[str, str]:
    out = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            m = re.match(r"CONFIG_(\w+)=(.*)", line)
            if m:
                out[m.group(1)] = m.group(2).strip('"')
    return out
