"""Bounded-work checks for the detector on large but in-limits records.

The functional assertions (bounded findings, bounded working set) run by default
and carry the real denial-of-service guarantee.  The wall-clock budget is opt-in
behind ``DOUBLE_FETCH_USERBUFFER_PERF`` so shared CI runners, which are several
times slower than a developer box under coverage, never fail on timing.
"""

from __future__ import annotations

import os
import time
import tracemalloc

from double_fetch_userbuffer.core.fetches import MAX_FINDINGS, find_double_fetches
from double_fetch_userbuffer.core.model import parse_function

#: Generous ceiling, checked only when the perf variable is set.
BUDGET_SECONDS = 20.0


def _connected_classes(n_classes, nodes_per_class):
    mem, defuse, guards, sinks, origin, carriers = [], [], [], [], {}, {}
    for c in range(n_classes):
        base = f"b{c}"
        nodes = [f"{c}_{k}" for k in range(nodes_per_class)]
        mem += [{"node": nd, "base": base, "offset": 0} for nd in nodes]
        defuse.append({"def": base, "uses": nodes})
        guards.append({"on_node": base, "dominates": nodes})
        sinks.append({"node": base, "kind": "open"})
        origin[base] = "user"
        carriers[base] = "mdl"
    return {"mem_accesses": mem, "ssa_defuse": defuse, "guards": guards,
            "sinks": sinks, "base_origin": origin, "carriers": carriers}


def _non_matching(n_classes, nodes_per_class, n_guards):
    mem = [{"node": f"{c}_{k}", "base": f"b{c}", "offset": 0}
           for c in range(n_classes) for k in range(nodes_per_class)]
    guards = [{"on_node": f"g{i}", "dominates": [f"z{i}"]} for i in range(n_guards)]
    return {"mem_accesses": mem, "guards": guards}


def test_fully_connected_record_is_bounded_in_output_and_memory():
    facts = parse_function(_connected_classes(200, 65))
    tracemalloc.start()
    try:
        result = find_double_fetches(facts)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert len(result.findings) <= MAX_FINDINGS
    assert result.truncated
    # Peak well under the 256 MB output ceiling, proving findings are capped as produced.
    assert peak < 64 * 1024 * 1024


def test_guard_flood_that_matches_nothing_produces_no_findings():
    facts = parse_function(_non_matching(60, 65, 20_000))
    result = find_double_fetches(facts)
    assert result.findings == []
    assert result.address_classes == 60


def test_optional_wall_clock_budget():
    facts = parse_function(_connected_classes(200, 65))
    started = time.perf_counter()
    result = find_double_fetches(facts)
    elapsed = time.perf_counter() - started
    assert len(result.findings) <= MAX_FINDINGS
    if os.environ.get("DOUBLE_FETCH_USERBUFFER_PERF"):
        assert elapsed < BUDGET_SECONDS
