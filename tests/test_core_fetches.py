from __future__ import annotations

from double_fetch_userbuffer.core import fetches
from double_fetch_userbuffer.core.fetches import MAX_PAIRS_PER_CLASS, find_double_fetches
from double_fetch_userbuffer.core.model import parse_function


def _find(data):
    return find_double_fetches(parse_function(data))


def _cve_shape(carrier="mdl", origin="user"):
    return {
        "function": "HsmpOpCreatePlaceholders",
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "relname", "offset": 0},
                         {"node": 30, "base": "relname", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"relname": origin},
        "carriers": {"relname": carrier},
    }


def test_detects_the_validate_then_reopen_triple():
    result = _find(_cve_shape())
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.validate_node == 10 and finding.use_node == 30
    assert finding.guard_on_node == 20 and finding.sink_node == 40
    assert finding.sink_kind == "open" and finding.origin == "user"
    assert finding.carrier.name == "mdl-mapped" and finding.user_mapped
    assert finding.rank == 3
    assert result.address_classes == 1


def test_no_guard_means_no_finding():
    data = _cve_shape()
    data["guards"] = []
    assert _find(data).findings == []


def test_guard_that_does_not_dominate_the_second_load_is_ignored():
    data = _cve_shape()
    data["guards"] = [{"on_node": 20, "dominates": [99]}]  # dominates something else
    assert _find(data).findings == []


def test_guard_on_a_different_value_is_ignored():
    data = _cve_shape()
    data["guards"] = [{"on_node": 777, "dominates": [30, 40]}]  # not connected to load 10
    assert _find(data).findings == []


def test_no_sink_means_no_finding():
    data = _cve_shape()
    data["sinks"] = []
    assert _find(data).findings == []


def test_single_read_of_an_address_is_never_a_double_fetch():
    data = _cve_shape()
    data["mem_accesses"] = [{"node": 10, "base": "relname", "offset": 0}]
    assert _find(data).findings == []


def test_private_copy_still_reported_but_ranked_low():
    result = _find(_cve_shape(carrier="private"))
    assert len(result.findings) == 1
    assert result.findings[0].rank == 1 and not result.findings[0].user_mapped


def test_kernel_origin_ranked_lowest():
    result = _find(_cve_shape(origin="kernel", carrier="mdl"))
    assert result.findings[0].rank == 0


def test_findings_are_ranked_most_suspicious_first():
    data = {
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]},
                       {"def": 50, "uses": [60]}, {"def": 70, "uses": [80]}],
        "mem_accesses": [{"node": 10, "base": "safe", "offset": 0}, {"node": 30, "base": "safe", "offset": 0},
                         {"node": 50, "base": "user", "offset": 0}, {"node": 70, "base": "user", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}, {"on_node": 60, "dominates": [70, 80]}],
        "sinks": [{"node": 40, "kind": "copy"}, {"node": 80, "kind": "open"}],
        "base_origin": {"safe": "kernel", "user": "user"},
        "carriers": {"safe": "private", "user": "mdl"},
    }
    result = _find(data)
    assert len(result.findings) == 2
    assert result.findings[0].base == "user" and result.findings[0].rank == 3
    assert result.findings[1].base == "safe"


def test_duplicate_triples_are_deduplicated():
    data = _cve_shape()
    data["sinks"] = [{"node": 40, "kind": "open"}, {"node": 40, "kind": "open"}]
    assert len(_find(data).findings) == 1


def test_truncation_notes_flow_through():
    data = _cve_shape()
    data["mem_accesses"].append({"node": 999, "base": "relname", "offset": 0})
    from double_fetch_userbuffer.core.model import Limits
    facts = parse_function(data, Limits(max_mem_accesses=1))
    result = find_double_fetches(facts)
    assert result.truncated and result.notes


def test_pair_cap_is_enforced(monkeypatch):
    # Many reads of the same address with a dominating guard and sink on every node.
    count = MAX_PAIRS_PER_CLASS  # force the pair cap
    nodes = list(range(1, 70))
    data = {
        "mem_accesses": [{"node": n, "base": "p", "offset": 0} for n in nodes],
        "guards": [{"on_node": n, "dominates": nodes} for n in nodes],
        "sinks": [{"node": n, "kind": "open"} for n in nodes],
        "base_origin": {"p": "user"},
        "carriers": {"p": "mdl"},
    }
    monkeypatch.setattr(fetches, "MAX_PAIRS_PER_CLASS", 4)
    result = find_double_fetches(parse_function(data))
    assert result.truncated
    assert any("read pairs examined" in note for note in result.notes)


def test_origin_prefers_user_then_kernel_across_several_base_spellings():
    # the two reads use different base spellings unified by a def/use chain; origin keyed on one of them
    data = {
        "ssa_defuse": [{"def": "b1", "uses": ["b2"]}, {"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "b1", "offset": 0}, {"node": 30, "base": "b2", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "copy"}],
        "base_origin": {"b2": "kernel"},  # only the second spelling is classified
        "carriers": {"b2": "systembuffer"},
    }
    result = _find(data)
    assert len(result.findings) == 1
    assert result.findings[0].origin == "kernel"
    assert result.findings[0].carrier.name == "system-buffer"


def test_user_origin_wins_when_two_spellings_disagree():
    data = {
        "ssa_defuse": [{"def": "b1", "uses": ["b2"]}, {"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "b1", "offset": 0}, {"node": 30, "base": "b2", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"b1": "kernel", "b2": "user"},
        "carriers": {"b1": "private", "b2": "mdl"},
    }
    result = _find(data)
    assert result.findings[0].origin == "user"
    assert result.findings[0].carrier.name == "mdl-mapped"  # the user-mutable carrier is preferred


def test_unknown_origin_when_nothing_is_classified():
    data = _cve_shape()
    data.pop("base_origin")
    data.pop("carriers")
    result = _find(data)
    assert result.findings[0].origin == "unknown"
    assert result.findings[0].rank == 0


def test_findings_cap(monkeypatch):
    monkeypatch.setattr(fetches, "MAX_FINDINGS", 1)
    data = {
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]},
                       {"def": 50, "uses": [60]}, {"def": 70, "uses": [80]}],
        "mem_accesses": [{"node": 10, "base": "a", "offset": 0}, {"node": 30, "base": "a", "offset": 0},
                         {"node": 50, "base": "b", "offset": 0}, {"node": 70, "base": "b", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}, {"on_node": 60, "dominates": [70, 80]}],
        "sinks": [{"node": 40, "kind": "open"}, {"node": 80, "kind": "open"}],
        "base_origin": {"a": "user", "b": "user"},
        "carriers": {"a": "mdl", "b": "mdl"},
    }
    result = find_double_fetches(parse_function(data))
    assert len(result.findings) == 1 and result.truncated
    assert any("double-fetch triples" in note for note in result.notes)


# -- bounded-work regressions (a large but in-limits record must not hang or blow memory) --


def _many_classes(n_classes, nodes_per_class, *, connect=True, user=True):
    """A record with ``n_classes`` address classes of ``nodes_per_class`` reads each."""
    mem, defuse, guards, sinks, origin, carriers = [], [], [], [], {}, {}
    for c in range(n_classes):
        base = f"b{c}"
        nodes = [f"{c}_{k}" for k in range(nodes_per_class)]
        mem += [{"node": nd, "base": base, "offset": 0} for nd in nodes]
        if connect:
            defuse.append({"def": base, "uses": nodes})
            guards.append({"on_node": base, "dominates": nodes})
            sinks.append({"node": base, "kind": "open"})
            origin[base] = "user" if user else "kernel"
            carriers[base] = "mdl" if user else "private"
    return {"mem_accesses": mem, "ssa_defuse": defuse, "guards": guards,
            "sinks": sinks, "base_origin": origin, "carriers": carriers}


def test_non_matching_guards_do_not_drive_a_per_pair_scan():
    # Many classes read repeatedly, plus a flood of guards that match nothing: the old
    # code scanned every guard for every read pair; the finder must stay bounded and empty.
    data = _many_classes(60, 65, connect=False)
    data["guards"] = [{"on_node": f"g{i}", "dominates": [f"z{i}"]} for i in range(20_000)]
    data["sinks"] = [{"node": f"s{i}", "kind": "open"} for i in range(5_000)]
    result = find_double_fetches(parse_function(data))
    assert result.findings == []
    assert result.address_classes == 60


def test_findings_memory_is_bounded_by_rank_buckets():
    # Every read pair of every fully connected class would be a finding; the result and its
    # working set must stay bounded to MAX_FINDINGS, not the millions of pre-cap matches.
    result = find_double_fetches(parse_function(_many_classes(50, 65)))
    assert len(result.findings) <= fetches.MAX_FINDINGS
    assert result.truncated
    assert all(f.rank == 3 for f in result.findings)


def test_total_pair_budget_stops_the_search(monkeypatch):
    monkeypatch.setattr(fetches, "MAX_PAIRS_TOTAL", 10)
    result = find_double_fetches(parse_function(_many_classes(40, 65)))
    assert result.truncated
    assert any("across the function" in note for note in result.notes)


def test_guard_index_budget_is_reported(monkeypatch):
    monkeypatch.setattr(fetches, "MAX_GUARD_INDEX_ENTRIES", 4)
    result = find_double_fetches(parse_function(_many_classes(20, 65)))
    assert result.truncated
    assert any("guard conditions indexed" in note for note in result.notes)


def test_all_rank_bands_filling_stops_the_search(monkeypatch):
    monkeypatch.setattr(fetches, "MAX_FINDINGS", 1)
    # One class per rank band fills every bucket; a trailing class is then skipped wholesale,
    # exercising the early stop once no band can grow.  The kept finding is the top rank.
    data = {
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]},
                       {"def": 50, "uses": [60]}, {"def": 70, "uses": [80]},
                       {"def": 90, "uses": [100]}, {"def": 110, "uses": [120]},
                       {"def": 130, "uses": [140]}, {"def": 150, "uses": [160]},
                       {"def": 170, "uses": [180]}, {"def": 190, "uses": [200]}],
        "mem_accesses": [{"node": 10, "base": "m", "offset": 0}, {"node": 30, "base": "m", "offset": 0},
                         {"node": 50, "base": "u", "offset": 0}, {"node": 70, "base": "u", "offset": 0},
                         {"node": 90, "base": "s", "offset": 0}, {"node": 110, "base": "s", "offset": 0},
                         {"node": 130, "base": "k", "offset": 0}, {"node": 150, "base": "k", "offset": 0},
                         {"node": 170, "base": "x", "offset": 0}, {"node": 190, "base": "x", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}, {"on_node": 60, "dominates": [70, 80]},
                   {"on_node": 100, "dominates": [110, 120]}, {"on_node": 140, "dominates": [150, 160]},
                   {"on_node": 180, "dominates": [190, 200]}],
        "sinks": [{"node": 40, "kind": "open"}, {"node": 80, "kind": "open"},
                  {"node": 120, "kind": "open"}, {"node": 160, "kind": "open"}, {"node": 200, "kind": "open"}],
        "base_origin": {"m": "user", "u": "user", "s": "user", "k": "kernel", "x": "user"},
        "carriers": {"m": "mdl", "u": "mystery", "s": "private", "k": "mdl", "x": "mdl"},
    }
    result = find_double_fetches(parse_function(data))
    assert len(result.findings) == 1 and result.findings[0].rank == 3
    assert result.truncated


def test_ranking_is_stable_when_a_band_is_capped(monkeypatch):
    monkeypatch.setattr(fetches, "MAX_FINDINGS", 1)
    # A user-mutable class (rank 3) first, then a kernel class (rank 0) that appears later;
    # the one kept finding must be the highest rank, not the first-seen.
    data = {
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]},
                       {"def": 50, "uses": [60]}, {"def": 70, "uses": [80]}],
        "mem_accesses": [{"node": 10, "base": "u", "offset": 0}, {"node": 30, "base": "u", "offset": 0},
                         {"node": 50, "base": "k", "offset": 0}, {"node": 70, "base": "k", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}, {"on_node": 60, "dominates": [70, 80]}],
        "sinks": [{"node": 40, "kind": "open"}, {"node": 80, "kind": "open"}],
        "base_origin": {"u": "user", "k": "kernel"},
        "carriers": {"u": "mdl", "k": "private"},
    }
    result = find_double_fetches(parse_function(data))
    assert len(result.findings) == 1 and result.findings[0].rank == 3
    assert result.truncated


def test_connected_sink_through_a_defuse_chain_is_found():
    # The sink node is joined to the second read only through a def/use chain, so the
    # root-keyed sink table (not node equality) must still find it.
    data = {
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}, {"def": 40, "uses": [55]}],
        "mem_accesses": [{"node": 10, "base": "p", "offset": 0}, {"node": 30, "base": "p", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 55, "kind": "copy"}],  # 55 is unified with use node 30 via 30->40->55
        "base_origin": {"p": "user"},
        "carriers": {"p": "mdl"},
    }
    result = find_double_fetches(parse_function(data))
    assert len(result.findings) == 1 and result.findings[0].sink_node == 55


def test_findings_cap_within_a_single_class_is_reported(monkeypatch):
    # One class only: the bucket fills on the first matching pair and the rest of the class is skipped;
    # that skip must be reported (truncated + "at least" note), not silent.
    monkeypatch.setattr(fetches, "MAX_FINDINGS", 1)
    data = {
        "ssa_defuse": [{"def": 10, "uses": [20]}],
        "mem_accesses": [{"node": 10, "base": "a", "offset": 0}, {"node": 30, "base": "a", "offset": 0},
                         {"node": 50, "base": "a", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 50]}],
        "sinks": [{"node": 30}, {"node": 50}],
        "base_origin": {"a": "user"},
        "carriers": {"a": "mdl"},
    }
    result = find_double_fetches(parse_function(data))
    assert len(result.findings) == 1
    assert result.truncated
    assert any(note.startswith("at least 1 double-fetch triples") for note in result.notes)


def test_findings_cap_reached_on_the_last_pair_is_not_reported(monkeypatch):
    # The bucket fills exactly on the class's last pair: nothing was skipped, so no cap note.
    monkeypatch.setattr(fetches, "MAX_FINDINGS", 1)
    data = _cve_shape()
    data["mem_accesses"] = [{"node": 30, "base": "relname", "offset": 0},
                            {"node": 10, "base": "relname", "offset": 0}]
    result = find_double_fetches(parse_function(data))
    assert len(result.findings) == 1
    assert not result.truncated and result.notes == []


def test_origin_keyed_on_a_non_root_non_access_spelling_is_used():
    # p0 is elected root (union by size), q is a child; the reads use base p1.  Origin and carrier are
    # keyed only on q, which is neither the root nor an access base.
    data = {
        "ssa_defuse": [{"def": "p0", "uses": ["p1"]}, {"def": "q", "uses": ["p1"]},
                       {"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "p1", "offset": 0}, {"node": 30, "base": "p1", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"q": "user"},
        "carriers": {"q": "mdl"},
    }
    facts = parse_function(data)
    from double_fetch_userbuffer.core.addrid import build_address_model
    model = build_address_model(facts)
    assert model.root("q") == model.root("p1") and model.root("p1") != "q"
    result = find_double_fetches(facts, model)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.origin == "user" and finding.carrier.name == "mdl-mapped"
    assert finding.rank == 3 and finding.user_mapped


def test_origin_rekeying_prefers_user_over_kernel_and_a_user_mutable_carrier():
    data = {
        "ssa_defuse": [{"def": "p0", "uses": ["p1", "k", "q"]}, {"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "p1", "offset": 0}, {"node": 30, "base": "p1", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"k": "kernel", "q": "user", "p0": "unknown"},
        "carriers": {"k": "private", "q": "alpc"},
    }
    result = _find(data)
    assert result.findings[0].origin == "user"
    assert result.findings[0].carrier.user_mutable is True
