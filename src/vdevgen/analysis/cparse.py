"""C parsing helpers on tree-sitter (functions and their extents)."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

import tree_sitter_c
from tree_sitter import Language, Node, Parser


@lru_cache(maxsize=1)
def _parser() -> Parser:
    return Parser(Language(tree_sitter_c.language()))


@dataclass
class CFunction:
    name: str
    start: int      # byte offsets in the file
    end: int
    signature: str
    body: str
    line: int


def _declarator_name(node: Node | None) -> str | None:
    while node is not None:
        if node.type == "identifier":
            return node.text.decode(errors="replace")
        if node.type in ("function_declarator", "pointer_declarator", "parenthesized_declarator",
                         "attributed_declarator"):
            node = node.child_by_field_name("declarator") or (node.named_children[0] if node.named_children else None)
            continue
        return None
    return None


def functions(code: bytes) -> list[CFunction]:
    tree = _parser().parse(code)
    out: list[CFunction] = []
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.type == "function_definition":
            decl = n.child_by_field_name("declarator")
            name = _declarator_name(decl)
            body = n.child_by_field_name("body")
            if name and body is not None:
                sig = code[n.start_byte:body.start_byte].decode(errors="replace").strip()
                out.append(CFunction(name, n.start_byte, n.end_byte, sig,
                                     code[n.start_byte:n.end_byte].decode(errors="replace"),
                                     n.start_point[0] + 1))
            continue
        stack.extend(n.children)
    out.sort(key=lambda f: f.start)
    return out
