from __future__ import annotations

import pytest

from double_fetch_userbuffer.core import double_fetch_userbuffer
from double_fetch_userbuffer.core.detect import analyze_function, analyze_functions
from double_fetch_userbuffer.core.errors import ParseError


def _cve():
    return {
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "p", "offset": 0}, {"node": 30, "base": "p", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"p": "user"},
        "carriers": {"p": "mdl"},
    }


def test_public_alias_matches_analyze_function():
    assert double_fetch_userbuffer is analyze_function
    result = double_fetch_userbuffer(_cve())
    assert len(result.findings) == 1


def test_analyze_functions_runs_each_record():
    results = analyze_functions([_cve(), {}, _cve()])
    assert len(results) == 3
    assert len(results[0].findings) == 1
    assert len(results[1].findings) == 0
    assert len(results[2].findings) == 1


def test_analyze_functions_rejects_a_non_list():
    with pytest.raises(ParseError):
        analyze_functions({"not": "a list"})


def test_analyze_function_propagates_parse_errors():
    with pytest.raises(ParseError):
        analyze_function({"mem_accesses": [{"node": None}]})
