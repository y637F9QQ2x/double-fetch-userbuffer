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


# -- single-function analysis runs off the UI thread -----------------------------------------


def test_this_function_runs_in_a_cancellable_background_task(registered, bn, monkeypatch):
    started = []
    original = plugin._FunctionTask.start

    def record_start(self):
        started.append(self)
        original(self)

    monkeypatch.setattr(plugin._FunctionTask, "start", record_start)
    bn.UI_ENABLED = True
    bv, func = _cve_function()
    result = plugin.cmd_this_function(bv, func)
    assert issubclass(plugin._FunctionTask, bn.BackgroundTaskThread)
    assert len(started) == 1 and started[0].can_cancel is True
    assert result is started[0].result and result.findings
    assert bv.reports


def test_this_function_reports_only_when_the_task_runs(registered, bn, monkeypatch):
    # An asynchronous host: start() returns before run(); nothing is analyzed on the calling thread.
    pending = []
    calls = []
    real = adapter.analyze_hlil_function
    monkeypatch.setattr(plugin._FunctionTask, "start", lambda self: pending.append(self))
    monkeypatch.setattr(adapter, "analyze_hlil_function", lambda *args: calls.append(args) or real(*args))
    bn.UI_ENABLED = True
    bv, func = _cve_function()
    assert plugin.cmd_this_function(bv, func) is None
    assert calls == [] and not bv.reports and len(pending) == 1
    pending[0].run()
    assert len(calls) == 1
    assert pending[0].result is not None and pending[0].result.findings
    assert bv.reports


def test_cancelled_function_task_shows_no_report(registered, bn):
    bn.UI_ENABLED = True
    bv, func = _cve_function()
    task = plugin._FunctionTask(bv, func)
    task.cancel()
    task.run()
    assert task.result is None and not bv.reports
    assert any(level == "warn" and "cancelled" in text for level, text, _ in bn.LOG)


def test_function_task_failure_is_logged_and_shown(registered, bn, monkeypatch):
    bn.UI_ENABLED = True

    def boom(*args):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(adapter, "analyze_hlil_function", boom)
    bv, func = _cve_function()
    assert plugin.cmd_this_function(bv, func) is None
    assert any(level == "error" and "kaboom" in text for level, text, _ in bn.LOG)
    assert bn.MESSAGES and bn.MESSAGES[-1][3] == bn.MessageBoxIcon.ErrorIcon


# -- whole-view scan reports what it could not analyze and the function cap ------------------


def _scan_view_with_problems(monkeypatch):
    bv, _ = _cve_function()
    _cve_function(bv=bv, name="second_fn")
    broken = H.function(bv, start=0x2000, name="broken_fn")
    no_il = H.function(bv, start=0x3000, name="no_il_fn")
    no_il._hlil = None
    real = adapter.analyze_hlil_function

    def analyze(view, func):
        if func is broken:
            raise RuntimeError("cannot load IL")
        return real(view, func)

    monkeypatch.setattr(adapter, "analyze_hlil_function", analyze)
    return bv


def test_scan_reports_failed_and_hlil_less_functions(registered, bn, monkeypatch):
    bn.UI_ENABLED = True
    bv = _scan_view_with_problems(monkeypatch)
    task = plugin.cmd_scan_view(bv)
    assert task.completed and len(task.results) == 2
    title, markdown, plaintext = bv.reports[-1]
    for text in (markdown, plaintext):
        assert "1 function(s) could not be analyzed" in text
        assert "1 function(s) had no High Level IL" in text
    assert any(level == "warn" and "could not be analyzed" in text for level, text, _ in bn.LOG)


def test_scan_cap_is_stated_in_the_report(registered, bn, monkeypatch):
    bn.UI_ENABLED = True
    bv, _ = _cve_function()
    _cve_function(bv=bv, name="second_fn")
    H.function(bv, start=0x2000, name="third_fn")
    bn.Settings.values["double_fetch_userbuffer.maxFunctions"] = 1
    task = plugin.cmd_scan_view(bv)
    _, markdown, plaintext = bv.reports[-1]
    for text in (markdown, plaintext):
        assert "stopped at the function cap (1): 1 of 3 functions scanned, 2 not scanned" in text
    warns = [text for level, text, _ in bn.LOG if level == "warn"]
    assert any("1 of 3 functions scanned" in text for text in warns)
    assert not any("at least 3 functions exist" in text for text in warns)


def test_scan_without_hits_states_the_cap_and_failures(registered, bn, monkeypatch):
    bn.UI_ENABLED = True
    bv = H.view()
    H.function(bv, start=0x1000, name="empty1")
    broken = H.function(bv, start=0x2000, name="broken")
    H.function(bv, start=0x3000, name="empty3")
    real = adapter.analyze_hlil_function

    def analyze(view, func):
        if func is broken:
            raise RuntimeError("cannot load IL")
        return real(view, func)

    monkeypatch.setattr(adapter, "analyze_hlil_function", analyze)
    bn.Settings.values["double_fetch_userbuffer.maxFunctions"] = 2
    task = plugin.cmd_scan_view(bv)
    assert task.results == []
    message = bn.MESSAGES[-1][1]
    assert "No user-buffer double fetch found across 2 function(s)." in message
    assert "stopped at the function cap (2): 2 of 3 functions scanned, 1 not scanned" in message
    assert "1 function(s) could not be analyzed" in message


def test_scan_notes_are_logged_without_ui(registered, bn, monkeypatch):
    bv = _scan_view_with_problems(monkeypatch)
    plugin.cmd_scan_view(bv)
    assert any("scan note: 1 function(s) had no High Level IL" in text for _, text, _ in bn.LOG)
