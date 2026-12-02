"""Continent/country selection model behind the TUI (no curses here)."""

from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from .countries import CONTINENTS, EXCLUDED, lookup

UNCHECKED, PARTIAL, CHECKED = 0, 1, 2


class Node:
    __slots__ = ("label", "code", "children", "expanded")

    def __init__(self, label: str, code: Optional[str] = None):
        self.label = label
        self.code = code
        self.children: List["Node"] = []
        self.expanded = False

    @property
    def is_group(self) -> bool:
        return self.code is None


class SelectionTree:
    def __init__(self, codes: Iterable[str], selected: Iterable[str] = ()):
        self.selected = {c.lower() for c in selected} - set(EXCLUDED)
        groups: Dict[str, Node] = {}
        for code in ({c.lower() for c in codes} - set(EXCLUDED)) | self.selected:
            name, continent = lookup(code)
            groups.setdefault(continent, Node(continent)).children.append(Node(name, code))
        order = {c: i for i, c in enumerate(CONTINENTS)}
        self.groups = sorted(groups.values(), key=lambda g: (order.get(g.label, 99), g.label))
        self._parent: Dict[str, Node] = {}
        for g in self.groups:
            g.children.sort(key=lambda n: n.label.lower())
            for c in g.children:
                self._parent[c.code] = g

    def counts(self, group: Node) -> Tuple[int, int]:
        total = len(group.children)
        return sum(1 for c in group.children if c.code in self.selected), total

    def state(self, node: Node) -> int:
        if not node.is_group:
            return CHECKED if node.code in self.selected else UNCHECKED
        sel, total = self.counts(node)
        if sel == 0:
            return UNCHECKED
        return CHECKED if sel == total else PARTIAL

    def toggle(self, node: Node) -> None:
        """Leaf: flip. Group: select all children unless all are selected."""
        if not node.is_group:
            self.selected ^= {node.code}
            return
        codes = {c.code for c in node.children}
        if self.state(node) == CHECKED:
            self.selected -= codes
        else:
            self.selected |= codes

    def clear(self) -> None:
        self.selected.clear()

    def parent(self, node: Node) -> Optional[Node]:
        return None if node.is_group else self._parent.get(node.code)

    def set_expanded(self, expanded: bool) -> None:
        for g in self.groups:
            g.expanded = expanded

    def rows(self, query: str = "") -> List[Tuple[int, Node]]:
        """Visible (depth, node) rows. A query shows matching countries
        under their continent regardless of expansion."""
        q = query.strip().lower()
        out: List[Tuple[int, Node]] = []
        for g in self.groups:
            if q:
                if q in g.label.lower():
                    kids = g.children
                else:
                    kids = [c for c in g.children if q in c.label.lower() or q == c.code]
                if not kids:
                    continue
            else:
                kids = g.children if g.expanded else []
            out.append((0, g))
            out.extend((1, c) for c in kids)
        return out

    def selected_codes(self) -> List[str]:
        return sorted(self.selected)
