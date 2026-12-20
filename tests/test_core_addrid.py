from __future__ import annotations

from double_fetch_userbuffer.core.addrid import build_address_model
from double_fetch_userbuffer.core.model import parse_function


def _model(data):
    return build_address_model(parse_function(data))


def test_same_base_and_offset_group_together():
    model = _model({"mem_accesses": [
        {"node": 1, "base": "p", "offset": 0},
        {"node": 2, "base": "p", "offset": 0},
        {"node": 3, "base": "p", "offset": 8},
    ]})
    classes = dict(model.address_classes())
    assert ("p", 0) in classes and len(classes[("p", 0)]) == 2
    assert ("p", 8) not in classes  # only one read of this address


def test_defuse_unifies_bases_that_are_the_same_value():
    # base 'v1' and 'v2' are the same SSA value via the chain, so reads at them share an address.
    model = _model({
        "ssa_defuse": [{"def": "v1", "uses": ["v2"]}],
        "mem_accesses": [
            {"node": 1, "base": "v1", "offset": 0},
            {"node": 2, "base": "v2", "offset": 0},
        ],
    })
    assert model.canonical_base("v1") == model.canonical_base("v2")
    assert len(model.address_classes()) == 1


def test_connected_reflects_the_chains():
    model = _model({"ssa_defuse": [{"def": 10, "uses": [11, 12]}]})
    assert model.connected(10, 11) and model.connected(11, 12)
    assert model.connected(5, 5)
    assert not model.connected(10, 99)


def test_duplicate_node_in_a_class_counts_once():
    model = _model({"mem_accesses": [
        {"node": 1, "base": "p", "offset": 0},
        {"node": 1, "base": "p", "offset": 0},
    ]})
    # the same node is one read, so the class collapses to a single access (no double fetch)
    assert model.address_classes() == []
    assert len(model.all_classes()) == 1


def test_all_classes_includes_single_reads():
    model = _model({"mem_accesses": [{"node": 1, "base": "p", "offset": 0}]})
    assert len(model.all_classes()) == 1
    assert model.address_classes() == []


def test_canonical_base_of_an_unknown_base_is_itself():
    model = _model({})
    assert model.canonical_base("never-seen") == "never-seen"
    assert not model.connected("a", "b")


def test_union_find_handles_chains_of_chains():
    model = _model({"ssa_defuse": [
        {"def": "a", "uses": ["b"]},
        {"def": "b", "uses": ["c"]},
        {"def": "c", "uses": ["d"]},
    ]})
    roots = {model.canonical_base(x) for x in ("a", "b", "c", "d")}
    assert len(roots) == 1
