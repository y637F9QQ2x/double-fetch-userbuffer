"""The validate-then-reopen double-fetch predicate over an address model.

For every memory address read at least twice (established by :mod:`.addrid`),
this module looks for the (validate-load, use-load, intervening-guard) shape:

* a guard's condition is derived from the first load's value
  (``connected(guard.on_node, validate_load.node)``);
* the guard dominates the second load (``use_load.node in guard.dominates``);
* the second load feeds a sink: an open, an allocation size or a copy
  (``connected(sink.node, use_load.node)``).

The base-pointer origin and the carrier taxonomy from :mod:`.carrier` rank each
finding; a user value whose carrier is a private kernel copy (the CVE-2025-55680
fix shape) ranks below every user-mutable or unrecognized carrier.

Total work is bounded independently of the product of the Limits caps: guards
and sinks are matched through O(1) lookup tables keyed on value identity (not a
linear scan per read pair), only guards and sinks that can reach an address read
twice are indexed, findings are collected into rank buckets each capped as they
are produced (not after the fact), and the whole search stops once every rank
bucket is full or a total read-pair budget is reached.  A cap that is hit adds
an "at least N" note to the result, and together the caps bound the time and
memory any input can use.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Dict, List, Optional, Set, Tuple

from .addrid import AddressModel, build_address_model
from .carrier import Carrier, classify_carrier, rank
from .model import FunctionFacts, Guard, MemAccess, Sink

__all__ = ["Finding", "FindResult", "find_double_fetches"]

#: Ordered pairs of same-address reads examined per address class.
MAX_PAIRS_PER_CLASS = 4_096
#: Read pairs examined across the whole function before the search stops (and reports "at least N").
MAX_PAIRS_TOTAL = 8_000_000
#: Findings returned in all (ranked); extras past this are counted, not dropped silently.
MAX_FINDINGS = 4_096
#: Entries kept in the guard lookup table before it stops growing (and reports "at least N").
MAX_GUARD_INDEX_ENTRIES = 2_000_000
#: Number of rank bands :func:`~.carrier.rank` can return (0 to 3 inclusive).
RANK_BANDS = 4


@dataclass(frozen=True)
class Finding:
    """One double-fetch triple: a validated first load, a used second load, the guard between them."""

    base: Any
    offset: int
    validate_node: Any
    use_node: Any
    guard_on_node: Any
    sink_node: Any
    sink_kind: str
    origin: str
    carrier: Carrier
    rank: int

    @property
    def user_mapped(self) -> bool:
        """Whether this finding sits on a user-origin, user-mutable carrier (the dangerous case)."""
        return self.origin == "user" and self.carrier.user_mutable is True


@dataclass
class FindResult:
    """Every double-fetch finding for one function, ranked, with any "at least N" caps noted."""

    findings: List[Finding]
    truncated: bool = False
    #: Count of same-address classes seen (two-or-more reads of one address).
    address_classes: int = 0
    notes: Optional[List[str]] = None

    def __post_init__(self) -> None:
        if self.notes is None:
            self.notes = []


#: Origin precedence when several spellings of one base disagree (read-only).
_ORIGIN_ORDER = MappingProxyType({"unknown": 0, "kernel": 1, "user": 2})


def _origins_by_class(facts: FunctionFacts, model: AddressModel) -> Dict[Any, str]:
    """``base_origin`` re-keyed by canonical base: ``user`` wins, then ``kernel``, then ``unknown``.

    The caller may key ``base_origin`` by any base spelling in the class (an
    access base, the elected root, or any other value unioned into the class);
    every key is canonicalized, so each spelling is consulted.
    """
    origins: Dict[Any, str] = {}
    for base, origin in facts.origin.items():
        root = model.canonical_base(base)
        previous = origins.get(root)
        if previous is None or _ORIGIN_ORDER.get(origin, 0) > _ORIGIN_ORDER.get(previous, 0):
            origins[root] = origin
    return origins


def _carriers_by_class(facts: FunctionFacts, model: AddressModel) -> Dict[Any, Carrier]:
    """``carriers`` re-keyed by canonical base, preferring a user-mutable carrier when several are recorded."""
    carriers: Dict[Any, Carrier] = {}
    for base, tag in facts.carriers.items():
        root = model.canonical_base(base)
        carrier = classify_carrier(tag)
        best = carriers.get(root)
        if best is None or (carrier.user_mutable is True and best.user_mutable is not True):
            carriers[root] = carrier
    return carriers


def _origin_of(origins: Dict[Any, str], canonical_base: Any) -> str:
    """The origin of an address class (``unknown`` when no spelling of its base is classified)."""
    return origins.get(canonical_base, "unknown")


def _carrier_of(carriers: Dict[Any, Carrier], canonical_base: Any) -> Carrier:
    """The carrier of an address class (the unknown carrier when none is recorded)."""
    carrier = carriers.get(canonical_base)
    return carrier if carrier is not None else classify_carrier(None)


def _access_identity(model: AddressModel, classes: list) -> Tuple[Set[Any], Set[Any]]:
    """The node ids, and their value roots, of every access in a two-or-more-read class.

    A guard or sink can only ever gate or feed one of these nodes, so only these
    are worth indexing; indexing anything else just wastes memory on crafted input.
    """
    nodes: Set[Any] = set()
    roots: Set[Any] = set()
    for _key, accesses in classes:
        for access in accesses:
            nodes.add(access.node)
            roots.add(model.root(access.node))
    return nodes, roots


def _sink_index(model: AddressModel, sinks: List[Sink]) -> Dict[Any, Sink]:
    """Map a value root to the first sink (in supplied order) whose node has that root."""
    index: Dict[Any, Sink] = {}
    for sink in sinks:
        index.setdefault(model.root(sink.node), sink)
    return index


def _guard_index(model: AddressModel, guards: List[Guard], access_nodes: Set[Any],
                 access_roots: Set[Any]) -> Tuple[Dict[Tuple[Any, Any], Guard], bool]:
    """Map ``(dominated node, condition-value root)`` to the first guard that validates there.

    Only guards whose condition value can belong to an address class (its root is
    the root of some access) and only their dominated nodes that are themselves
    accesses are indexed: no ``(validate, use)`` pair can look any other guard up.
    The table stops growing at :data:`MAX_GUARD_INDEX_ENTRIES`; the second return
    value says whether it was capped.
    """
    index: Dict[Tuple[Any, Any], Guard] = {}
    for guard in guards:
        on_root = model.root(guard.on_node)
        if on_root not in access_roots:
            continue
        for dominated in guard.dominates:
            if dominated not in access_nodes:
                continue
            key = (dominated, on_root)
            if key in index:
                continue
            if len(index) >= MAX_GUARD_INDEX_ENTRIES:
                return index, True
            index[key] = guard
    return index, False


def _pairs(accesses: List[MemAccess]) -> List[Tuple[MemAccess, MemAccess]]:
    """Ordered, distinct-node pairs ``(validate, use)`` of one address class, capped."""
    result: List[Tuple[MemAccess, MemAccess]] = []
    for i, first in enumerate(accesses):
        for j, second in enumerate(accesses):
            if i == j or first.node == second.node:
                continue
            result.append((first, second))
            if len(result) >= MAX_PAIRS_PER_CLASS:
                return result
    return result


def find_double_fetches(facts: FunctionFacts, model: Optional[AddressModel] = None) -> FindResult:
    """Find every validate-then-reopen double-fetch triple described by ``facts``.

    The findings are ranked most suspicious first: user origin on a user-mutable
    carrier, then unknown carrier, then a safe (private-copy) carrier, then
    non-user origins.  Within a rank, order follows first appearance so the
    report is deterministic.
    """
    if model is None:
        model = build_address_model(facts)

    result = FindResult(findings=[])
    classes = model.address_classes()
    result.address_classes = len(classes)

    access_nodes, access_roots = _access_identity(model, classes)
    sinks = _sink_index(model, facts.sinks)
    guards, guard_index_capped = _guard_index(model, facts.guards, access_nodes, access_roots)
    origins = _origins_by_class(facts, model)
    carriers = _carriers_by_class(facts, model)

    # One bucket per rank band; each is capped as it fills, so peak memory is bounded by
    # RANK_BANDS * MAX_FINDINGS findings no matter how many pairs match.
    buckets: List[List[Finding]] = [[] for _ in range(RANK_BANDS)]
    seen_triples: Set[Tuple[Any, ...]] = set()
    pair_cap_hit = False
    pairs_total_hit = False
    findings_capped = False
    pairs_examined = 0
    full_bands = 0

    for (canonical_base, offset), accesses in classes:
        if full_bands >= RANK_BANDS:
            break
        if pairs_examined >= MAX_PAIRS_TOTAL:
            pairs_total_hit = True
            break
        origin = _origin_of(origins, canonical_base)
        carrier = _carrier_of(carriers, canonical_base)
        band = rank(origin, carrier)
        bucket = buckets[band]
        if len(bucket) >= MAX_FINDINGS:
            findings_capped = True
            continue
        pairs = _pairs(accesses)
        if len(pairs) >= MAX_PAIRS_PER_CLASS:
            pair_cap_hit = True
        for pair_index, (validate, use) in enumerate(pairs):
            if pairs_examined >= MAX_PAIRS_TOTAL:
                pairs_total_hit = True
                break
            pairs_examined += 1
            guard = guards.get((use.node, model.root(validate.node)))
            if guard is None:
                continue
            sink = sinks.get(model.root(use.node))
            if sink is None:
                continue
            key = (canonical_base, offset, validate.node, use.node, guard.on_node, sink.node)
            if key in seen_triples:
                continue
            seen_triples.add(key)
            bucket.append(Finding(
                base=canonical_base, offset=offset, validate_node=validate.node, use_node=use.node,
                guard_on_node=guard.on_node, sink_node=sink.node, sink_kind=sink.kind, origin=origin,
                carrier=carrier, rank=band,
            ))
            # A class has a single rank band, so once this band's bucket is full no later pair
            # in the class can add; stop this class and record that one band is capped.  Pairs
            # left unexamined in this class may hold more findings, so the cap is reported.
            if len(bucket) >= MAX_FINDINGS:
                full_bands += 1
                if pair_index + 1 < len(pairs):
                    findings_capped = True
                break

    # Concatenate buckets most suspicious first; each is already in first-appearance order.
    ordered: List[Finding] = []
    for band in range(RANK_BANDS - 1, -1, -1):
        ordered.extend(buckets[band])
    if len(ordered) > MAX_FINDINGS:
        findings_capped = True
        ordered = ordered[:MAX_FINDINGS]
    result.findings = ordered

    if findings_capped:
        result.notes.append(f"at least {MAX_FINDINGS} double-fetch triples (only the first {MAX_FINDINGS} are listed)")
        result.truncated = True
    if pair_cap_hit:
        result.notes.append(f"at least {MAX_PAIRS_PER_CLASS} read pairs examined in one address class")
        result.truncated = True
    if pairs_total_hit:
        result.notes.append(f"at least {MAX_PAIRS_TOTAL} read pairs examined across the function")
        result.truncated = True
    if guard_index_capped:
        result.notes.append(f"at least {MAX_GUARD_INDEX_ENTRIES} guard conditions indexed")
        result.truncated = True
    for note in facts.truncations:
        result.notes.append(note)
        result.truncated = True
    return result
