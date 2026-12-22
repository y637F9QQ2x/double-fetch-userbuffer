from __future__ import annotations

import pytest

from double_fetch_userbuffer.core.model import Limits, parse_function
from double_fetch_userbuffer.core.errors import ParseError


def _minimal():
    return {
        "function": {"name": "f", "address": 0x1000},
        "ssa_defuse": [{"def": 1, "uses": [2, 3]}],
        "mem_accesses": [{"node": 1, "base": "p", "offset": 4}],
        "guards": [{"on_node": 2, "dominates": [3]}],
        "sinks": [{"node": 3, "kind": "Open"}],
        "base_origin": {"p": "user"},
        "carriers": {"p": "MDL"},
    }


def test_parses_a_well_formed_record():
    facts = parse_function(_minimal())
    assert facts.name == "f" and facts.address == 0x1000
    assert facts.defuse == [(1, (2, 3))]
    assert facts.mem_accesses[0].base == "p" and facts.mem_accesses[0].offset == 4
    assert facts.guards[0].on_node == 2 and 3 in facts.guards[0].dominates
    assert facts.sinks[0].kind == "open"  # lower-cased
    assert facts.origin["p"] == "user"
    assert facts.carriers["p"] == "mdl"


def test_function_may_be_a_bare_string():
    facts = parse_function({"function": "HsmpOpCreatePlaceholders"})
    assert facts.name == "HsmpOpCreatePlaceholders" and facts.address is None


def test_empty_record_is_valid_and_empty():
    facts = parse_function({})
    assert facts.name == "" and not facts.mem_accesses and not facts.guards


def test_absent_lists_default_to_empty():
    facts = parse_function({"mem_accesses": None, "guards": None, "sinks": None, "ssa_defuse": None})
    assert facts.mem_accesses == [] and facts.guards == [] and facts.sinks == []


def test_origin_object_form_sets_origin_and_carrier():
    facts = parse_function({"base_origin": {"p": {"origin": "USER", "carrier": "Type3"}}})
    assert facts.origin["p"] == "user" and facts.carriers["p"] == "type3"


@pytest.mark.parametrize("data, where", [
    ({"function": 5}, "function"),
    ({"ssa_defuse": 5}, "ssa_defuse"),
    ({"ssa_defuse": [5]}, "ssa_defuse[0]"),
    ({"ssa_defuse": [{"def": None}]}, "ssa_defuse[0].def"),
    ({"ssa_defuse": [{"def": 1, "uses": 5}]}, "ssa_defuse[0].uses"),
    ({"ssa_defuse": [{"def": 1, "uses": [None]}]}, "ssa_defuse[0].uses[0]"),
    ({"mem_accesses": [5]}, "mem_accesses[0]"),
    ({"mem_accesses": [{"node": None, "base": "p"}]}, "mem_accesses[0].node"),
    ({"mem_accesses": [{"node": 1, "base": None}]}, "mem_accesses[0].base"),
    ({"mem_accesses": [{"node": 1, "base": "p", "offset": "x"}]}, "mem_accesses[0].offset"),
    ({"mem_accesses": [{"node": 1, "base": "p", "offset": True}]}, "mem_accesses[0].offset"),
    ({"guards": [5]}, "guards[0]"),
    ({"guards": [{"on_node": None}]}, "guards[0].on_node"),
    ({"guards": [{"on_node": 1, "dominates": 5}]}, "guards[0].dominates"),
    ({"sinks": [5]}, "sinks[0]"),
    ({"sinks": [{"node": 1, "kind": 5}]}, "sinks[0].kind"),
    ({"base_origin": 5}, "base_origin"),
    ({"base_origin": {"p": 5}}, "base_origin['p']"),
    ({"base_origin": {"p": "sideways"}}, "base_origin['p']"),
    ({"base_origin": {"p": {"carrier": "mdl"}}}, "base_origin['p']"),
    ({"carriers": {"p": 5}}, "carriers['p']"),
])
def test_malformed_fields_raise_parse_error(data, where):
    with pytest.raises(ParseError) as info:
        parse_function(data)
    assert info.value.where == where


def test_non_dict_record_raises():
    with pytest.raises(ParseError):
        parse_function([1, 2, 3])


def test_bool_is_not_a_node():
    with pytest.raises(ParseError):
        parse_function({"mem_accesses": [{"node": True, "base": "p"}]})


def test_overlong_token_is_rejected():
    limits = Limits(max_token_length=8)
    with pytest.raises(ParseError):
        parse_function({"mem_accesses": [{"node": "x" * 9, "base": "p"}]}, limits)


def test_offset_out_of_range_is_rejected():
    with pytest.raises(ParseError):
        parse_function({"mem_accesses": [{"node": 1, "base": "p", "offset": 1 << 70}]})


def test_sink_kind_defaults_to_unknown_when_empty():
    facts = parse_function({"sinks": [{"node": 1, "kind": "   "}]})
    assert facts.sinks[0].kind == "unknown"


def test_caps_truncate_and_record_at_least_notes():
    limits = Limits(max_mem_accesses=2, max_guards=2, max_sinks=2, max_defuse_chains=2,
                    max_uses_per_chain=2, max_dominated_per_guard=2)
    data = {
        "mem_accesses": [{"node": i, "base": "p", "offset": 0} for i in range(5)],
        "guards": [{"on_node": i, "dominates": list(range(5))} for i in range(5)],
        "sinks": [{"node": i, "kind": "open"} for i in range(5)],
        "ssa_defuse": [{"def": i, "uses": list(range(5))} for i in range(5)],
    }
    facts = parse_function(data, limits)
    assert len(facts.mem_accesses) == 2 and len(facts.guards) == 2 and len(facts.sinks) == 2
    assert len(facts.defuse) == 2
    assert any("at least 2 memory accesses" in note for note in facts.truncations)
    assert any("def/use chains" in note for note in facts.truncations)
    assert any("uses in a def/use chain" in note for note in facts.truncations)
    assert any("dominated nodes" in note for note in facts.truncations)


def test_integer_node_magnitude_is_capped_like_a_string_token():
    limits = Limits(max_token_length=8)
    # A short string token is fine; an equally short integer is fine too.
    parse_function({"mem_accesses": [{"node": 123, "base": "p", "offset": 0}]}, limits)
    # An arbitrary-precision integer node is rejected the way an overlong string node is,
    # and with a ParseError (never a str-conversion or other foreign exception).
    with pytest.raises(ParseError) as info:
        parse_function({"mem_accesses": [{"node": 10 ** 500, "base": "p", "offset": 0}]}, limits)
    assert info.value.where == "mem_accesses[0].node"
    with pytest.raises(ParseError):
        parse_function({"mem_accesses": [{"node": 1, "base": 10 ** 500, "offset": 0}]}, limits)


def test_base_origin_carrier_honors_the_caller_limit():
    # The carrier on the object form of base_origin must be capped by the supplied limits,
    # exactly like the carriers-dict path, not by the module default.
    limits = Limits(max_token_length=8)
    by_origin = parse_function({"base_origin": {"p": {"origin": "user", "carrier": "x" * 50}}}, limits)
    by_carriers = parse_function({"carriers": {"p": "x" * 50}}, limits)
    assert len(by_origin.carriers["p"]) == 8
    assert len(by_carriers.carriers["p"]) == 8


def test_too_many_origin_entries_raise():
    limits = Limits(max_origin_entries=1)
    with pytest.raises(ParseError):
        parse_function({"base_origin": {"a": "user", "b": "kernel"}}, limits)
    with pytest.raises(ParseError):
        parse_function({"carriers": {"a": "mdl", "b": "alpc"}}, limits)


def test_huge_int_and_long_string_keys_raise_parse_error_not_value_error():
    for section in ("base_origin", "carriers"):
        for key in (1 << 20000, 1 << 16384, -(1 << 20000), "k" * 100_000):
            with pytest.raises(ParseError):
                parse_function({section: {key: "user" if section == "base_origin" else "mdl"}})


def test_wide_but_allowed_int_key_with_a_bad_value_raises_parse_error():
    # 15000 bits passes the width guard but is past the base-10 repr digit limit; the error path must
    # still format the key without raising a plain ValueError.
    key = 1 << 15000
    with pytest.raises(ParseError) as info:
        parse_function({"base_origin": {key: "sideways"}})
    assert info.value.where.startswith("base_origin[0x")
    with pytest.raises(ParseError) as info:
        parse_function({"carriers": {key: 5}})
    assert info.value.where.startswith("carriers[0x")
    facts = parse_function({"base_origin": {key: "user"}, "carriers": {key: "mdl"}})
    assert facts.origin[key] == "user" and facts.carriers[key] == "mdl"
