"""Typed, bounded facts parsed from a supplied Binary Ninja analysis record.

The core never derives analysis from raw bytes.  A caller (another program
such as bn-orchestrator-mcp, or this plugin's own adapter) supplies a plain
``dict`` of structured facts about one function; :func:`parse_function` turns it
into the immutable records the detector works over, rejecting anything
malformed with :class:`~.errors.ParseError` and refusing oversized input before
any work is done.

Shape of the supplied record (every key optional; an absent list is empty)::

    {
      "function":    "HsmpOpCreatePlaceholders" | {"name": ..., "address": ...},
      "ssa_defuse":  [{"def": node, "uses": [node, ...]}, ...],
      "mem_accesses":[{"node": node, "base": base, "offset": int}, ...],
      "guards":      [{"on_node": node, "dominates": [node, ...]}, ...],
      "sinks":       [{"node": node, "kind": "open"|"length"|"copy"|...}, ...],
      "base_origin": {base: "user"|"kernel"| {"origin": ..., "carrier": ...}},
      "carriers":    {base: "type3"|"alpc"|"mdl"|"nameinfo"|...},
    }

A ``node`` is any JSON string or integer that identifies an IL expression; a
``base`` identifies a pointer value.  Identity is by value, so the caller may
use expression indices, SSA value names, or any stable token.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .errors import ParseError

__all__ = [
    "LIMITS",
    "Guard",
    "Limits",
    "MemAccess",
    "FunctionFacts",
    "Sink",
    "parse_function",
]


@dataclass(frozen=True)
class Limits:
    """Hard caps applied before and during analysis so no input can exhaust memory or time."""

    max_defuse_chains: int = 100_000
    max_uses_per_chain: int = 100_000
    max_mem_accesses: int = 200_000
    max_guards: int = 100_000
    max_dominated_per_guard: int = 200_000
    max_sinks: int = 100_000
    max_origin_entries: int = 200_000
    #: Longest a node or base token may be (characters); longer tokens are rejected.
    max_token_length: int = 4_096


LIMITS = Limits()


def _is_node(value: Any) -> bool:
    return isinstance(value, (str, int)) and not isinstance(value, bool)


def _check_node(value: Any, where: str, limits: Limits) -> Any:
    if not _is_node(value):
        raise ParseError("a node must be a string or integer", where)
    if isinstance(value, str) and len(value) > limits.max_token_length:
        raise ParseError(f"token longer than {limits.max_token_length} characters", where)
    # An integer node is a dict key and a tuple member; cap its magnitude the way a string
    # token's length is capped so an arbitrary-precision literal cannot drive outsized hashing
    # or comparison work.  bit_length() is used (never str()) because base-10 int conversion is
    # itself length-limited and would raise a non-ParseError on a huge value.
    if isinstance(value, int) and value.bit_length() > limits.max_token_length * 4:
        raise ParseError(f"integer node wider than {limits.max_token_length * 4} bits", where)
    return value


def _check_offset(value: Any, where: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ParseError("offset must be an integer", where)
    if not -(1 << 63) <= value < (1 << 64):
        raise ParseError("offset out of range", where)
    return value


def _as_list(value: Any, where: str) -> List[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ParseError("expected a list", where)
    return value


def _as_dict(value: Any, where: str) -> Dict[Any, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ParseError("expected an object", where)
    return value


def _cap(items: List[Any], limit: int, where: str) -> Tuple[List[Any], bool]:
    """``items`` truncated to ``limit``; the second value says whether anything was dropped."""
    if len(items) > limit:
        return items[:limit], True
    return items, False


@dataclass(frozen=True)
class MemAccess:
    """One read of ``offset`` bytes into the pointer value ``base`` at IL node ``node``."""

    node: Any
    base: Any
    offset: int


@dataclass(frozen=True)
class Guard:
    """A branch condition derived from the value at ``on_node`` that dominates ``dominates``."""

    on_node: Any
    dominates: frozenset


@dataclass(frozen=True)
class Sink:
    """A dangerous use of the value at ``node``; ``kind`` is a sink category such as ``open`` or ``copy``."""

    node: Any
    kind: str


@dataclass
class FunctionFacts:
    """Everything the detector needs about one function, already validated and capped."""

    name: str = ""
    address: Optional[int] = None
    defuse: List[Tuple[Any, Tuple[Any, ...]]] = field(default_factory=list)
    mem_accesses: List[MemAccess] = field(default_factory=list)
    guards: List[Guard] = field(default_factory=list)
    sinks: List[Sink] = field(default_factory=list)
    origin: Dict[Any, str] = field(default_factory=dict)
    carriers: Dict[Any, str] = field(default_factory=dict)
    #: Human-readable notes about caps that dropped input (each says "at least N").
    truncations: List[str] = field(default_factory=list)


def _origin_value(raw: Any, where: str, limits: Limits) -> Tuple[str, Optional[str]]:
    """``(origin, carrier)`` from an origin entry that is either a string or an object."""
    if isinstance(raw, str):
        origin = raw
        carrier: Optional[str] = None
    elif isinstance(raw, dict):
        origin = raw.get("origin")
        carrier = raw.get("carrier")
        if not isinstance(origin, str):
            raise ParseError("origin object needs a string 'origin'", where)
        if carrier is not None and not isinstance(carrier, str):
            raise ParseError("'carrier' must be a string", where)
    else:
        raise ParseError("origin must be a string or an object", where)
    origin = origin.strip().lower()
    if origin not in ("user", "kernel", "unknown"):
        raise ParseError(f"origin must be 'user', 'kernel' or 'unknown', not {origin!r}", where)
    if carrier is not None:
        carrier = carrier.strip().lower()[: limits.max_token_length]
    return origin, carrier


def _hashable_base(value: Any, where: str, limits: Limits) -> Any:
    return _check_node(value, where, limits)


def _key_text(value: Any) -> str:
    """A bounded label for an already-validated key (hex for an int: never the base-10 digit limit)."""
    if isinstance(value, int):
        return hex(value)
    return repr(value)


def parse_function(data: Any, limits: Limits = LIMITS) -> FunctionFacts:
    """Validate a supplied function record and return bounded :class:`FunctionFacts`.

    Raises :class:`~.errors.ParseError` on any malformed field.  Lists longer
    than their cap are truncated and a note is recorded, so the analysis stays
    bounded and the report can say "at least N".
    """
    if not isinstance(data, dict):
        raise ParseError("a function record must be an object", "function")

    facts = FunctionFacts()

    function = data.get("function")
    if isinstance(function, str):
        facts.name = function[: limits.max_token_length]
    elif isinstance(function, dict):
        name = function.get("name", "")
        facts.name = name[: limits.max_token_length] if isinstance(name, str) else ""
        address = function.get("address")
        if isinstance(address, int) and not isinstance(address, bool):
            facts.address = address
    elif function is not None:
        raise ParseError("'function' must be a string or an object", "function")

    chains = _as_list(data.get("ssa_defuse"), "ssa_defuse")
    chains, dropped = _cap(chains, limits.max_defuse_chains, "ssa_defuse")
    if dropped:
        facts.truncations.append(f"at least {limits.max_defuse_chains} def/use chains")
    for index, chain in enumerate(chains):
        where = f"ssa_defuse[{index}]"
        if not isinstance(chain, dict):
            raise ParseError("each def/use chain must be an object", where)
        definition = _check_node(chain.get("def"), f"{where}.def", limits)
        uses_raw = _as_list(chain.get("uses"), f"{where}.uses")
        uses_raw, use_dropped = _cap(uses_raw, limits.max_uses_per_chain, f"{where}.uses")
        if use_dropped:
            facts.truncations.append(f"at least {limits.max_uses_per_chain} uses in a def/use chain")
        uses = tuple(_check_node(use, f"{where}.uses[{j}]", limits) for j, use in enumerate(uses_raw))
        facts.defuse.append((definition, uses))

    accesses = _as_list(data.get("mem_accesses"), "mem_accesses")
    accesses, dropped = _cap(accesses, limits.max_mem_accesses, "mem_accesses")
    if dropped:
        facts.truncations.append(f"at least {limits.max_mem_accesses} memory accesses")
    for index, access in enumerate(accesses):
        where = f"mem_accesses[{index}]"
        if not isinstance(access, dict):
            raise ParseError("each memory access must be an object", where)
        node = _check_node(access.get("node"), f"{where}.node", limits)
        base = _hashable_base(access.get("base"), f"{where}.base", limits)
        offset = _check_offset(access.get("offset", 0), f"{where}.offset")
        facts.mem_accesses.append(MemAccess(node, base, offset))

    guards = _as_list(data.get("guards"), "guards")
    guards, dropped = _cap(guards, limits.max_guards, "guards")
    if dropped:
        facts.truncations.append(f"at least {limits.max_guards} guards")
    for index, guard in enumerate(guards):
        where = f"guards[{index}]"
        if not isinstance(guard, dict):
            raise ParseError("each guard must be an object", where)
        on_node = _check_node(guard.get("on_node"), f"{where}.on_node", limits)
        dominated_raw = _as_list(guard.get("dominates"), f"{where}.dominates")
        dominated_raw, dom_dropped = _cap(dominated_raw, limits.max_dominated_per_guard, f"{where}.dominates")
        if dom_dropped:
            facts.truncations.append(f"at least {limits.max_dominated_per_guard} dominated nodes under a guard")
        dominated = frozenset(_check_node(item, f"{where}.dominates[{j}]", limits)
                              for j, item in enumerate(dominated_raw))
        facts.guards.append(Guard(on_node, dominated))

    sinks = _as_list(data.get("sinks"), "sinks")
    sinks, dropped = _cap(sinks, limits.max_sinks, "sinks")
    if dropped:
        facts.truncations.append(f"at least {limits.max_sinks} sinks")
    for index, sink in enumerate(sinks):
        where = f"sinks[{index}]"
        if not isinstance(sink, dict):
            raise ParseError("each sink must be an object", where)
        node = _check_node(sink.get("node"), f"{where}.node", limits)
        kind = sink.get("kind", "")
        if not isinstance(kind, str):
            raise ParseError("sink 'kind' must be a string", f"{where}.kind")
        facts.sinks.append(Sink(node, kind.strip().lower()[: limits.max_token_length] or "unknown"))

    origin = _as_dict(data.get("base_origin"), "base_origin")
    if len(origin) > limits.max_origin_entries:
        raise ParseError(f"more than {limits.max_origin_entries} base_origin entries", "base_origin")
    for base, raw in origin.items():
        # Validate the key before formatting it, and format it with _key_text: repr() of a wide
        # int key raises a plain ValueError (the int-to-str digit limit) instead of ParseError.
        key = _hashable_base(base, "base_origin key", limits)
        where = f"base_origin[{_key_text(key)}]"
        value, carrier = _origin_value(raw, where, limits)
        facts.origin[key] = value
        if carrier is not None:
            facts.carriers[key] = carrier

    carriers = _as_dict(data.get("carriers"), "carriers")
    if len(carriers) > limits.max_origin_entries:
        raise ParseError(f"more than {limits.max_origin_entries} carrier entries", "carriers")
    for base, raw in carriers.items():
        key = _hashable_base(base, "carriers key", limits)
        where = f"carriers[{_key_text(key)}]"
        if not isinstance(raw, str):
            raise ParseError("each carrier must be a string", where)
        facts.carriers[key] = raw.strip().lower()[: limits.max_token_length]

    return facts
