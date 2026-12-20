"""Same memory base+offset identity over supplied SSA def/use chains.

Two reads target the same memory when their pointer values are the same SSA
value and their offsets are equal.  The caller supplies def/use chains that say
which IL nodes carry the same value; this module unions them with a disjoint-set
forest, canonicalizes every access's base through that forest, and groups the
accesses by ``(canonical base, offset)``.  The same forest answers whether two
nodes are connected, which the detector uses to tie a guard to the load it
checks and a sink to the load that feeds it.

Everything here is value-identity bookkeeping: no byte is read, and the forest
is built once and then only queried.
"""

from __future__ import annotations

from typing import Any, Dict, Hashable, List, Tuple

from .model import FunctionFacts, MemAccess

__all__ = ["AddressModel", "build_address_model"]


class _Union:
    """A tiny union-find over hashable node ids (path-compressed, union by size)."""

    __slots__ = ("_parent", "_size")

    def __init__(self) -> None:
        self._parent: Dict[Hashable, Hashable] = {}
        self._size: Dict[Hashable, int] = {}

    def add(self, item: Hashable) -> None:
        if item not in self._parent:
            self._parent[item] = item
            self._size[item] = 1

    def find(self, item: Hashable) -> Hashable:
        parent = self._parent
        if item not in parent:
            return item
        # Iterative find with full path compression (no recursion: inputs can be deep).
        root = item
        while parent[root] != root:
            root = parent[root]
        while parent[item] != root:
            parent[item], item = root, parent[item]
        return root

    def union(self, a: Hashable, b: Hashable) -> None:
        self.add(a)
        self.add(b)
        ra, rb = self.find(a), self.find(b)
        if ra == rb:
            return
        if self._size[ra] < self._size[rb]:
            ra, rb = rb, ra
        self._parent[rb] = ra
        self._size[ra] += self._size[rb]


class AddressModel:
    """Canonical base ids and node connectivity derived from the def/use chains."""

    __slots__ = ("_union", "_classes")

    def __init__(self, union: _Union, classes: Dict[Tuple[Hashable, int], List[MemAccess]]) -> None:
        self._union = union
        self._classes = classes

    def canonical_base(self, base: Hashable) -> Hashable:
        """The representative id of ``base`` after unioning the def/use chains."""
        return self._union.find(base)

    def root(self, node: Hashable) -> Hashable:
        """The representative id of any node (``connected(a, b)`` iff ``root(a) == root(b)``)."""
        return self._union.find(node)

    def connected(self, a: Any, b: Any) -> bool:
        """Whether ``a`` and ``b`` are the same value (same node, or joined by a def/use chain)."""
        if a == b:
            return True
        return self._union.find(a) == self._union.find(b)

    def address_classes(self) -> List[Tuple[Tuple[Hashable, int], List[MemAccess]]]:
        """Each ``((canonical base, offset), accesses)`` group, in a deterministic order.

        Only groups with two or more accesses are returned: a single read of an
        address can never be a double fetch.  The order follows the first
        appearance of each class so reports are stable.
        """
        return [(key, accesses) for key, accesses in self._classes.items() if len(accesses) >= 2]

    def all_classes(self) -> List[Tuple[Tuple[Hashable, int], List[MemAccess]]]:
        """Every address class, including single reads (used for counting and tests)."""
        return list(self._classes.items())


def build_address_model(facts: FunctionFacts) -> AddressModel:
    """Build the union-find from ``facts.defuse`` and group the accesses by canonical base and offset."""
    union = _Union()
    for definition, uses in facts.defuse:
        union.add(definition)
        for use in uses:
            union.union(definition, use)

    # Group accesses in first-seen order so the resulting report is deterministic.
    classes: Dict[Tuple[Hashable, int], List[MemAccess]] = {}
    for access in facts.mem_accesses:
        key = (union.find(access.base), access.offset)
        classes.setdefault(key, []).append(access)

    # Deduplicate accesses that share the same node within a class (a node is one read).
    for key, accesses in list(classes.items()):
        if len(accesses) > 1:
            by_node = {}
            for access in accesses:
                by_node.setdefault(access.node, access)
            classes[key] = list(by_node.values())
    return AddressModel(union, classes)
