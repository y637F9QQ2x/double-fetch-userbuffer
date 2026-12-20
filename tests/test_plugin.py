from __future__ import annotations

import binaryninja as bn
import pytest

from double_fetch_userbuffer import bn_adapter as adapter
from double_fetch_userbuffer import plugin
import hlilbuild as H


@pytest.fixture
def registered():
    plugin._REGISTERED = False
    plugin._register_settings()
    yield


def _cve_function(bv=None, name="HsmpOpCreatePlaceholders"):
    bv = bv or H.view()
    func = H.function(bv, name=name)
    hl = func.hlil
    mdl = H.var(func, "mdl")
    rel_def = bn.HighLevelILVarInit(hl, bn.Variable("rel"),
                                    H.call(func, "MmMapLockedPagesSpecifyCache", [mdl], bv=bv, callee_address=0x9000))
    l1 = H.deref_field(func, H.var(func, "rel"), 0, size=2)
    guard = H.if_(func, H.cmp_e(func, l1, H.const(func, 0x5C, 2)),
                  true=H.block(func, [
                      H.call(func, "FltCreateFileEx2", [H.deref_field(func, H.var(func, "rel"), 0, size=2)],
                             bv=bv, callee_address=0x9100),
                  ]))
    H.set_root(func, H.block(func, [rel_def, guard]))
    return bv, func


def test_this_function_reports_the_finding(registered, bn):
    bn.UI_ENABLED = True
    bv, func = _cve_function()
    result = plugin.cmd_this_function(bv, func)
    assert result is not None and result.findings
    assert bv.reports, "a markdown report was shown"
    assert "HsmpOpCreatePlaceholders" in bv.reports[-1][1]


def test_this_function_without_a_function_warns(registered, bn):
    assert plugin.cmd_this_function(bn.BinaryView(b""), None) is None
    assert any(level == "warn" for level, _, _ in bn.LOG)


def test_user_buffers_only_filters_safe_findings(registered, bn):
    # a private-copy (safe) function: still a re-read, but filtered out by default
    bv = H.view()
    func = H.function(bv, name="safe_fn")
    hl = func.hlil
    local_def = bn.HighLevelILVarInit(hl, bn.Variable("local"),
                                      H.call(func, "ExAllocatePool2", [H.const(func, 0x40)], bv=bv,
                                             callee_address=0xA000))
    l1 = H.deref_field(func, H.var(func, "local"), 0, size=2)
    guard = H.if_(func, H.cmp_e(func, l1, H.const(func, 0x5C, 2)),
                  true=H.block(func, [
                      H.call(func, "FltCreateFileEx2", [H.deref_field(func, H.var(func, "local"), 0, size=2)],
                             bv=bv, callee_address=0xA100),
                  ]))
    H.set_root(func, H.block(func, [local_def, guard]))

    bn.Settings.values["double_fetch_userbuffer.userBuffersOnly"] = True
    assert plugin.cmd_this_function(bv, func).findings == []
    bn.Settings.values["double_fetch_userbuffer.userBuffersOnly"] = False
    assert plugin.cmd_this_function(bv, func).findings  # now the low-rank finding shows


def test_scan_view_reports_across_functions(registered, bn):
    bn.UI_ENABLED = True
    bv, _ = _cve_function()
    _cve_function(bv=bv, name="second_fn")
    task = plugin.cmd_scan_view(bv)
    assert task is not None and task.completed
    assert len(task.results) == 2
    assert bv.reports and "double-fetch triple" in bv.reports[-1][1]


def test_scan_view_handles_no_findings(registered, bn):
    bv = H.view()
    H.function(bv, name="empty")  # no root -> no facts
    task = plugin.cmd_scan_view(bv)
    assert task.results == []
    assert any("No user-buffer double fetch" in text for _, text, _ in bn.LOG)


def test_scan_view_respects_the_function_cap(registered, bn):
    bv, _ = _cve_function()
    _cve_function(bv=bv, name="second_fn")
    bn.Settings.values["double_fetch_userbuffer.maxFunctions"] = 1
    task = plugin.cmd_scan_view(bv)
    assert any("function cap" in text for level, text, _ in bn.LOG if level == "warn")
    assert len(task.results) <= 1


def test_scan_view_without_ui_logs_reports(registered, bn):
    bv, _ = _cve_function()
    task = plugin.cmd_scan_view(bv)
    assert task.completed
    assert any("double-fetch" in text for _, text, _ in bn.LOG)


def test_scan_view_requires_a_view():
    assert plugin.cmd_scan_view(None) is None


def test_read_settings_fall_back_to_defaults(registered, bn):
    assert plugin._read_bool("userBuffersOnly") is True
    assert plugin._read_int("maxFunctions") == 20000
    bn.Settings.values["double_fetch_userbuffer.maxFunctions"] = -5  # invalid -> default
    assert plugin._read_int("maxFunctions") == 20000
    bn.Settings.fail_reads = True
    assert plugin._read_bool("userBuffersOnly") is True
    assert plugin._read_int("maxFunctions") == 20000


def test_safe_wrapper_logs_and_swallows(registered, bn):
    def boom(bv):
        raise RuntimeError("kaboom")

    wrapped = plugin._safe(boom)
    assert wrapped(object()) is None
    assert any("boom failed" in text for level, text, _ in bn.LOG if level == "error")


def test_commands_run_through_the_wrappers(registered, bn):
    plugin._REGISTERED = False
    plugin.register()
    commands = {command.name: command for command in bn.PluginCommand.registered}
    bv, func = _cve_function()
    out = commands["User-Buffer Double-Fetch Finder\\Find Double Fetches in This Function"].action(bv, func)
    assert out is not None
