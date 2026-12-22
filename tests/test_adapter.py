from __future__ import annotations

import binaryninja as bn
import pytest

from double_fetch_userbuffer import bn_adapter as adapter
import hlilbuild as H


def _cve_function():
    """Build the CVE-2025-55680 shape in High Level IL and return (bv, func)."""
    bv = H.view()
    func = H.function(bv)
    hl = func.hlil
    mdl = H.var(func, "mdl")
    # rel = MmMapLockedPagesSpecifyCache(mdl)  -> a user-mutable MDL mapping
    rel_init = H.call(func, "MmMapLockedPagesSpecifyCache", [mdl], bv=bv, callee_address=0x9000)
    rel_def = bn.HighLevelILVarInit(hl, bn.Variable("rel"), rel_init)
    # validate: if (rel->name[0] == '\\') ...
    l1 = H.deref_field(func, H.var(func, "rel"), 0, size=2)
    guard = H.if_(func, H.cmp_e(func, l1, H.const(func, 0x5C, 2)),
                  true=H.block(func, [
                      # re-read the same field and pass it to FltCreateFileEx2 (open sink)
                      H.call(func, "FltCreateFileEx2", [H.deref_field(func, H.var(func, "rel"), 0, size=2)],
                             bv=bv, callee_address=0x9100),
                  ]))
    root = H.block(func, [rel_def, guard])
    H.set_root(func, root)
    return bv, func


def test_facts_describe_the_double_fetch():
    bv, func = _cve_function()
    facts = adapter.facts_for_function(bv, func)
    assert facts["function"]["name"] == "HsmpOpCreatePlaceholders"
    # two reads of the same field of the same pointer value
    bases = {(access["base"], access["offset"]) for access in facts["mem_accesses"]}
    assert ("var:rel", 0) in bases
    assert len(facts["mem_accesses"]) >= 2
    assert any(sink["kind"] == "open" for sink in facts["sinks"])
    assert facts["guards"], "the if-condition became a guard"
    assert "user" in facts["base_origin"].values()
    assert "mdl" in facts["carriers"].values()


def test_adapter_end_to_end_flags_the_triple():
    bv, func = _cve_function()
    result = adapter.analyze_hlil_function(bv, func)
    assert result.findings, "the adapter facts yield a double-fetch triple"
    top = result.findings[0]
    assert top.user_mapped and top.rank == 3
    assert top.sink_kind == "open"


def test_safe_capture_to_local_is_not_user_mapped():
    """A value captured into a private pool copy before both reads ranks low (the fix shape)."""
    bv = H.view()
    func = H.function(bv, name="HsmpOpCreatePlaceholders_fixed")
    hl = func.hlil
    # local = ExAllocatePool2(...); the reads below are of 'local', a private kernel copy
    local_init = H.call(func, "ExAllocatePool2", [H.const(func, 0x40)], bv=bv, callee_address=0xA000)
    local_def = bn.HighLevelILVarInit(hl, bn.Variable("local"), local_init)
    l1 = H.deref_field(func, H.var(func, "local"), 0, size=2)
    guard = H.if_(func, H.cmp_e(func, l1, H.const(func, 0x5C, 2)),
                  true=H.block(func, [
                      H.call(func, "FltCreateFileEx2", [H.deref_field(func, H.var(func, "local"), 0, size=2)],
                             bv=bv, callee_address=0xA100),
                  ]))
    H.set_root(func, H.block(func, [local_def, guard]))
    result = adapter.analyze_hlil_function(bv, func)
    # still a same-address re-read, but the carrier is a private copy, so it is ranked low, not user-mapped
    assert all(not finding.user_mapped for finding in result.findings)


def test_parameter_type_hint_sets_user_origin():
    bv = H.view()
    func = H.function(bv)
    hl = func.hlil
    H.param(func, "Type3InputBuffer", "void*")
    l1 = H.deref_field(func, H.var(func, "Type3InputBuffer"), 8, size=4)
    guard = H.if_(func, H.cmp_e(func, l1, H.const(func, 1, 4)),
                  true=H.block(func, [
                      H.call(func, "memcpy", [H.deref_field(func, H.var(func, "Type3InputBuffer"), 8, size=4)],
                             bv=bv, callee_address=0xB000),
                  ]))
    H.set_root(func, H.block(func, [guard]))
    result = adapter.analyze_hlil_function(bv, func)
    assert any(finding.origin == "user" and finding.carrier.name == "type3-input-buffer"
               for finding in result.findings)


def test_function_with_no_hlil_is_empty():
    bv = H.view()
    func = H.function(bv)
    facts = adapter.facts_for_function(bv, func)  # no root set
    assert facts["mem_accesses"] == [] and facts["guards"] == []


def test_function_label_falls_back_to_address():
    bv = H.view()
    func = bv.add_function(0x2222, "")
    assert adapter.function_label(func) == "sub_2222"


def test_instructions_fallback_when_no_root():
    bv = H.view()
    func = H.function(bv)
    # a single non-block root through the .instructions fallback path
    load = H.deref_field(func, H.var(func, "p"), 0)
    func.hlil.root = None
    # emulate a build with only .instructions: monkeypatch via a tiny shim
    func.hlil.root = load
    facts = adapter.facts_for_function(bv, func)
    assert facts["mem_accesses"]


def test_log_and_ui_helpers(bn):
    adapter.log("warn", "hello")
    assert any(level == "warn" and "hello" in text for level, text, _ in bn.LOG)
    assert adapter.ui_enabled() is False
    bn.UI_ENABLED = True
    assert adapter.ui_enabled() is True


def test_show_report_prefers_the_view(bn):
    bv = H.view()
    adapter.show_report(bv, "t", "# md", "plain")
    assert bv.reports and bv.reports[0][0] == "t"
    adapter.show_report(None, "t2", "# md2", "plain2")
    assert bn.REPORTS and bn.REPORTS[-1][0] == "t2"


def test_show_message_maps_icons(bn):
    adapter.show_message("t", "err", error=True)
    adapter.show_message("t", "warn", warning=True)
    adapter.show_message("t", "info")
    icons = [icon for _, _, _, icon in bn.MESSAGES]
    assert bn.MessageBoxIcon.ErrorIcon in icons and bn.MessageBoxIcon.WarningIcon in icons


# -- import call targets (HLIL_IMPORT / HLIL_EXTERN_PTR) --------------------------------------


def _import_shape(extern=False, open_name="FltCreateFileEx2", map_name="MmMapLockedPagesSpecifyCache"):
    """The CVE shape, but both kernel APIs are called through import slots as in a real PE driver."""
    bv = H.view()
    func = H.function(bv)
    hl = func.hlil
    rel_init = H.import_call(func, map_name, [H.var(func, "mdl")], bv, slot_address=0x9800, extern=extern)
    rel_def = bn.HighLevelILVarInit(hl, bn.Variable("rel"), rel_init)
    l1 = H.deref_field(func, H.var(func, "rel"), 0, size=2)
    guard = H.if_(func, H.cmp_e(func, l1, H.const(func, 0x5C, 2)),
                  true=H.block(func, [
                      H.import_call(func, open_name, [H.deref_field(func, H.var(func, "rel"), 0, size=2)], bv,
                                    slot_address=0x9808, extern=extern),
                  ]))
    H.set_root(func, H.block(func, [rel_def, guard]))
    return bv, func


@pytest.mark.parametrize("extern", [False, True])
def test_import_call_targets_resolve_sinks_and_carriers(extern):
    bv, func = _import_shape(extern=extern)
    facts = adapter.facts_for_function(bv, func)
    assert any(sink["kind"] == "open" for sink in facts["sinks"]), "an imported open call is a sink"
    assert "mdl" in facts["carriers"].values(), "an imported MDL mapping call sets the carrier"
    result = adapter.analyze_hlil_function(bv, func)
    assert result.findings and result.findings[0].user_mapped and result.findings[0].rank == 3


def test_import_slot_prefix_is_stripped():
    bv, func = _import_shape(open_name="__imp_FltCreateFileEx2", map_name="__imp_MmMapLockedPagesSpecifyCache")
    result = adapter.analyze_hlil_function(bv, func)
    assert result.findings and result.findings[0].sink_kind == "open"
    assert result.findings[0].carrier.name == "mdl-mapped"
    assert adapter._sink_kind("__imp_exallocatepool2") == "length"
    assert adapter._sink_kind("imp_memcpy") == "copy"
    assert adapter._sink_kind("__imp__memmove@12") == "copy"


# -- IL-walk caps reach the report ----------------------------------------------------------


def _notes_of(result):
    return " | ".join(result.notes or [])


def test_node_cap_is_noted_in_the_result(bn, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_NODES", 3)
    bv, func = _cve_function()
    result = adapter.analyze_hlil_function(bv, func)
    assert result.truncated
    assert "at least 3 IL nodes" in _notes_of(result)
    assert any(level == "warn" and "node cap" in text for level, text, _ in bn.LOG)


def test_depth_cap_is_noted_in_the_result(bn, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_DEPTH", 2)
    bv, func = _cve_function()
    result = adapter.analyze_hlil_function(bv, func)
    assert result.truncated
    assert "deeper than 2 levels" in _notes_of(result)
    assert any(level == "warn" and "deeper than" in text for level, text, _ in bn.LOG)


def test_sink_fanout_cap_is_noted_in_the_result(bn, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_FANOUT", 2)
    bv = H.view()
    func = H.function(bv)
    args = [H.var(func, f"a{i}") for i in range(4)]
    H.set_root(func, H.block(func, [H.call(func, "memcpy", args, bv=bv, callee_address=0xB000)]))
    builder = adapter._Builder(bv, func)
    record = builder.build()
    assert len(record["sinks"]) == 2
    result = adapter.analyze_hlil_function(bv, func)
    assert result.truncated and "sink call's parameters" in _notes_of(result)
    assert any(level == "warn" and "sink call" in text for level, text, _ in bn.LOG)


def test_sink_fanout_at_the_cap_exactly_is_not_noted(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_FANOUT", 4)
    bv = H.view()
    func = H.function(bv)
    args = [H.var(func, f"a{i}") for i in range(4)]
    H.set_root(func, H.block(func, [H.call(func, "memcpy", args, bv=bv, callee_address=0xB000)]))
    result = adapter.analyze_hlil_function(bv, func)
    assert not result.truncated and result.notes == []


def test_guard_fanout_cap_is_noted_in_the_result(bn, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_FANOUT", 1)
    bv = H.view()
    func = H.function(bv)
    condition = H.cmp_e(func, H.var(func, "x"), H.var(func, "y"))
    H.set_root(func, H.block(func, [H.if_(func, condition, true=H.block(func, [H.var(func, "z")]))]))
    result = adapter.analyze_hlil_function(bv, func)
    assert result.truncated and "guard condition" in _notes_of(result)


def test_dominated_cap_is_noted_in_the_result(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_NODES", 50)
    bv = H.view()
    func = H.function(bv)
    true_branch = H.block(func, [H.var(func, f"t{i}") for i in range(30)])
    false_branch = H.block(func, [H.var(func, f"f{i}") for i in range(30)])
    H.set_root(func, H.if_(func, H.var(func, "c"), true=true_branch, false=false_branch))
    result = adapter.analyze_hlil_function(bv, func)
    assert result.truncated and "under one guard" in _notes_of(result)


def test_uncapped_walk_adds_no_notes():
    bv, func = _cve_function()
    result = adapter.analyze_hlil_function(bv, func)
    assert result.findings and not result.truncated and result.notes == []
