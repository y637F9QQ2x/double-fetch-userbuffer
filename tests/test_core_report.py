from __future__ import annotations

from double_fetch_userbuffer.core.detect import analyze_function
from double_fetch_userbuffer.core.fetches import FindResult
from double_fetch_userbuffer.core.report import markdown_report, text_report


def _cve():
    return analyze_function({
        "function": "HsmpOpCreatePlaceholders",
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "relname", "offset": 0},
                         {"node": 30, "base": "relname", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"relname": "user"},
        "carriers": {"relname": "mdl"},
    })


def test_text_report_lists_the_triple():
    text = text_report(_cve(), "HsmpOpCreatePlaceholders")
    assert "HsmpOpCreatePlaceholders" in text
    assert "double-fetch triple" in text
    assert "open sink" in text
    assert "mdl-mapped" in text
    assert "Address classes read two or more times: 1" in text


def test_markdown_report_has_a_table_and_carrier_detail():
    md = markdown_report(_cve(), "HsmpOpCreatePlaceholders")
    assert md.startswith("# User-buffer double fetches in HsmpOpCreatePlaceholders")
    assert "| # | base + offset |" in md
    assert "## Carrier detail" in md
    assert "MDL mapping over probed-and-locked user pages" in md


def test_reports_handle_no_findings():
    empty = FindResult(findings=[], address_classes=0)
    assert "No validate-then-reopen double fetch" in text_report(empty, "f")
    assert "No validate-then-reopen double fetch" in markdown_report(empty, "f")


def test_reports_handle_an_unnamed_function():
    empty = FindResult(findings=[], address_classes=2)
    assert "function" in text_report(empty, "")
    assert "function" in markdown_report(empty, "")


def test_notes_are_rendered():
    result = _cve()
    result.notes = ["at least 5 memory accesses"]
    assert "at least 5 memory accesses" in text_report(result, "f")
    assert "## Notes" in markdown_report(result, "f")
    empty = FindResult(findings=[], address_classes=0, notes=["note-x"])
    assert "note-x" in markdown_report(empty, "f")


def _single(carrier, origin):
    return analyze_function({
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "p", "offset": 0}, {"node": 30, "base": "p", "offset": 0}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "copy"}],
        "base_origin": {"p": origin},
        "carriers": {"p": carrier},
    })


def test_rank_labels_render_for_every_band():
    assert "user-mutable carrier" in text_report(_single("mdl", "user"), "f")
    assert "carrier unclassified" in text_report(_single("mystery", "user"), "f")
    assert "private-copy carrier (likely safe)" in text_report(_single("private", "user"), "f")
    assert "non-user base" in text_report(_single("mdl", "kernel"), "f")
    assert "non-user base" in markdown_report(_single("mdl", "kernel"), "f")


def test_string_base_and_int_node_render():
    result = analyze_function({
        "ssa_defuse": [{"def": 0x10, "uses": [0x20]}, {"def": 0x30, "uses": [0x40]}],
        "mem_accesses": [{"node": 0x10, "base": 0x5000, "offset": 8}, {"node": 0x30, "base": 0x5000, "offset": 8}],
        "guards": [{"on_node": 0x20, "dominates": [0x30, 0x40]}],
        "sinks": [{"node": 0x40, "kind": "copy"}],
        "base_origin": {0x5000: "user"},
        "carriers": {0x5000: "alpc"},
    })
    text = text_report(result, "f")
    assert "0x5000" in text and "0x8" in text


def _negative_offset():
    return analyze_function({
        "ssa_defuse": [{"def": 10, "uses": [20]}, {"def": 30, "uses": [40]}],
        "mem_accesses": [{"node": 10, "base": "p", "offset": -16}, {"node": 30, "base": "p", "offset": -16}],
        "guards": [{"on_node": 20, "dominates": [30, 40]}],
        "sinks": [{"node": 40, "kind": "open"}],
        "base_origin": {"p": "user"},
        "carriers": {"p": "mdl"},
    })


def test_negative_offset_renders_with_a_single_sign():
    result = _negative_offset()
    text = text_report(result, "f")
    assert "p-0x10" in text and "p+-0x10" not in text
    md = markdown_report(result, "f")
    assert "`p`-0x10" in md and "+-0x10" not in md
