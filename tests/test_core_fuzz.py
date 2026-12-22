"""Randomized robustness checks: the detector raises only ParseError and never hangs or crashes."""

from __future__ import annotations

import json
import random
import string

import pytest

from double_fetch_userbuffer.core import analyze_function, parse_function
from double_fetch_userbuffer.core.errors import ParseError
from double_fetch_userbuffer.core.fetches import FindResult, find_double_fetches

ITERATIONS = 2500

_NODES = [0, 1, 2, 10, 20, 30, 40, "a", "b", "p", "relname", "v1", "v2", True, None, 1.5, [1], {"x": 1}]
_BASES = ["p", "relname", 0x5000, "v1", "", "x" * 10, None, True]
_ORIGINS = ["user", "kernel", "unknown", "sideways", 5, None, {"origin": "user", "carrier": "mdl"}, {"carrier": "x"}]
_CARRIERS = ["mdl", "alpc", "type3", "nameinfo", "private", "systembuffer", "mystery", "", None, 5]
_KINDS = ["open", "copy", "length", "unknown", "", 5, None]


def _node(rng):
    return rng.choice(_NODES)


def _random_record(rng):
    def chain():
        return {"def": _node(rng), "uses": [_node(rng) for _ in range(rng.randrange(4))]}

    def access():
        return {"node": _node(rng), "base": rng.choice(_BASES), "offset": rng.choice([0, 4, 8, -1, "x", 1 << 70, True])}

    def guard():
        return {"on_node": _node(rng), "dominates": [_node(rng) for _ in range(rng.randrange(4))]}

    def sink():
        return {"node": _node(rng), "kind": rng.choice(_KINDS)}

    record = {}
    if rng.random() < 0.9:
        record["ssa_defuse"] = [chain() for _ in range(rng.randrange(5))]
    if rng.random() < 0.9:
        record["mem_accesses"] = [access() for _ in range(rng.randrange(6))]
    if rng.random() < 0.9:
        record["guards"] = [guard() for _ in range(rng.randrange(4))]
    if rng.random() < 0.9:
        record["sinks"] = [sink() for _ in range(rng.randrange(4))]
    if rng.random() < 0.7:
        record["base_origin"] = {rng.choice(["p", "relname", "v1"]): rng.choice(_ORIGINS)}
    if rng.random() < 0.7:
        record["carriers"] = {rng.choice(["p", "relname", "v1"]): rng.choice(_CARRIERS)}
    if rng.random() < 0.3:
        record["function"] = rng.choice(["f", {"name": "f", "address": 0x10}, {"name": 5}, 5, None])
    if rng.random() < 0.1:
        record = rng.choice([[], "text", 5, None, {"ssa_defuse": 5}])
    return record


def test_analyze_function_raises_only_parse_error():
    rng = random.Random(0x55680)
    produced = 0
    for _ in range(ITERATIONS):
        record = _random_record(rng)
        try:
            result = analyze_function(record)
        except ParseError:
            continue
        produced += 1
        assert isinstance(result, FindResult)
        assert result.address_classes >= 0
        for finding in result.findings:
            assert finding.rank in (0, 1, 2, 3)
            assert finding.validate_node != finding.use_node
    assert produced > 0  # some random records are well formed enough to analyze


def test_valid_records_are_idempotent_under_reparse():
    rng = random.Random(7)
    for _ in range(ITERATIONS // 5):
        record = _random_record(rng)
        try:
            facts = parse_function(record)
        except ParseError:
            continue
        again = find_double_fetches(facts)
        once = find_double_fetches(facts)
        assert len(again.findings) == len(once.findings)


def test_mutated_json_text_is_handled():
    rng = random.Random(0xBADF)
    base = {
        "ssa_defuse": [{"def": 10, "uses": [20]}],
        "mem_accesses": [{"node": 10, "base": "p", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30]}],
        "sinks": [{"node": 30, "kind": "open"}],
        "base_origin": {"p": "user"},
    }
    text = json.dumps(base)
    for _ in range(ITERATIONS):
        data = bytearray(text.encode("utf-8"))
        for _ in range(rng.randrange(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            parsed = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            continue
        try:
            analyze_function(parsed)
        except ParseError:
            continue


def test_random_strings_never_crash_the_parser():
    rng = random.Random(1)
    alphabet = string.printable + "\x00\ufeff"
    for _ in range(ITERATIONS // 5):
        blob = "".join(rng.choice(alphabet) for _ in range(rng.randrange(40)))
        with pytest.raises(ParseError):
            parse_function(blob)


def test_huge_and_long_origin_and_carrier_keys_raise_only_parse_error():
    # Python-dict callers can pass int keys: wide ints (past the base-10 repr digit limit) and long
    # strings must be rejected or accepted cleanly, never raise a plain ValueError.
    rng = random.Random(0x4300)
    keys = [1 << 14300, 1 << 16384, 1 << 16385, -(1 << 15000), 1 << 50000, "k" * 4096, "k" * 4097,
            "x" * 100_000, 0x5000]
    values = ["user", "kernel", "sideways", 5, {"origin": "user", "carrier": "mdl"}]
    for _ in range(ITERATIONS // 5):
        record = {"mem_accesses": [{"node": 1, "base": "p", "offset": 0}, {"node": 2, "base": "p", "offset": 0}]}
        if rng.random() < 0.5:
            record["base_origin"] = {rng.choice(keys): rng.choice(values)}
        else:
            record["carriers"] = {rng.choice(keys): rng.choice(["mdl", 5, None])}
        try:
            analyze_function(record)
        except ParseError:
            continue
