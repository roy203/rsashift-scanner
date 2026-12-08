"""tree-sitter parsing helpers for Python with iterative traversal."""

from __future__ import annotations

from collections.abc import Iterator
from functools import cache

import tree_sitter as ts
import tree_sitter_python as tsp


@cache
def _parser() -> ts.Parser:
    return ts.Parser(ts.Language(tsp.language()))


def parse(content: bytes) -> ts.Tree:
    return _parser().parse(content)


def iter_nodes(root: ts.Node) -> Iterator[ts.Node]:
    """Pre-order traversal without recursion (deeply nested input is safe)."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(node.children))


def count_errors(root: ts.Node) -> int:
    if not root.has_error:
        return 0
    return sum(1 for n in iter_nodes(root) if n.type == "ERROR" or n.is_missing)


def text(node: ts.Node | None) -> str:
    if node is None or node.text is None:
        return ""
    return node.text.decode("utf-8", errors="replace")


def line_of(node: ts.Node) -> int:
    return int(node.start_point[0]) + 1


def string_value(node: ts.Node | None) -> str | None:
    """Return the value of a plain string literal (no interpolation), else None."""
    if node is None or node.type != "string":
        return None
    parts: list[str] = []
    for child in node.children:
        if child.type == "interpolation":
            return None
        if child.type == "string_content" or child.type == "escape_sequence":
            parts.append(text(child))
    return "".join(parts)
