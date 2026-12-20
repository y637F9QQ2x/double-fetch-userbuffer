"""Plugin registration (settings and commands) and the command implementations.

``register`` is idempotent; the package entry point calls it once when Binary
Ninja loads the plugin.  The scan of a whole view runs as a cancellable
background task; a single function is analyzed inline.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable, List, Optional, Tuple

import binaryninja
from binaryninja import BackgroundTaskThread, PluginCommand, Settings

from . import bn_adapter as adapter
from .core.fetches import Finding, FindResult
from .core.report import markdown_report, text_report

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "cmd_scan_view", "cmd_this_function", "register"]

TITLE = "User-Buffer Double-Fetch Finder"
MENU = "User-Buffer Double-Fetch Finder\\"
SETTINGS_GROUP = "double_fetch_userbuffer"

_REGISTERED = False

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("userBuffersOnly", {
        "title": "User buffers only",
        "type": "boolean",
        "default": True,
        "description": ("Report only double fetches whose base pointer is a user-mapped carrier "
                        "(Type3InputBuffer, ALPC view, MDL-mapped pages, minifilter name-info). Off also lists "
                        "private-copy and non-user bases, ranked lower."),
    }),
    ("maxFunctions", {
        "title": "Maximum functions per scan",
        "type": "number",
        "default": 20000,
        "description": "Upper bound on the functions a whole-view scan analyzes before it stops.",
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for name, props in SETTINGS:
        if not settings.register_setting(_key(name), json.dumps(props)) and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _read_bool(name: str) -> bool:
    try:
        settings = Settings()
        if not settings.contains(_key(name)):
            return bool(_DEFAULTS[name])
        return bool(settings.get_bool(_key(name)))
    except Exception:
        return bool(_DEFAULTS[name])


def _read_int(name: str) -> int:
    default = int(_DEFAULTS[name])
    try:
        settings = Settings()
        if not settings.contains(_key(name)):
            return default
        value = settings.get_integer(_key(name))
        return int(value) if isinstance(value, int) and not isinstance(value, bool) and value > 0 else default
    except Exception:
        return default


def _ui() -> bool:
    return adapter.ui_enabled()


def _notify(text: str, *, level: str = "info") -> None:
    adapter.log(level, text)
    if _ui():
        adapter.show_message(TITLE, text, error=level == "error", warning=level == "warn")


def _kept(result: FindResult, user_only: bool) -> List[Finding]:
    if not user_only:
        return list(result.findings)
    return [finding for finding in result.findings if finding.user_mapped]


def _report(bv: Any, title: str, result: FindResult, name: str) -> None:
    markdown = markdown_report(result, name)
    plaintext = text_report(result, name)
    adapter.show_report(bv, title, markdown, plaintext)


def cmd_this_function(bv: Any, func: Any) -> Optional[FindResult]:
    """Analyze the current function and show its double-fetch report."""
    if func is None:
        _notify("No function here to analyze.", level="warn")
        return None
    user_only = _read_bool("userBuffersOnly")
    result = adapter.analyze_hlil_function(bv, func)
    name = adapter.function_label(func)
    kept = _kept(result, user_only)
    filtered = FindResult(findings=kept, truncated=result.truncated, address_classes=result.address_classes,
                          notes=list(result.notes or []))
    if not kept:
        suffix = " user-buffer" if user_only else ""
        _notify(f"No{suffix} double fetch found in {name} "
                f"({result.address_classes} address class(es) read two or more times).",
                level="info")
    else:
        adapter.log("info", f"{name}: {len(kept)} double-fetch triple(s)")
    if _ui():
        _report(bv, f"{TITLE}: {name}", filtered, name)
    return filtered


class _ScanTask(BackgroundTaskThread):
    """Scan every function of a view for double fetches (cancellable)."""

    def __init__(self, bv: Any) -> None:
        super().__init__(f"{TITLE}: scanning", True)
        self.bv = bv
        self.results: List[Tuple[str, FindResult]] = []
        self.completed = False

    def run(self) -> None:
        try:
            self._run()
        except Exception:
            adapter.log("error", f"scan failed:\n{traceback.format_exc()}")
            if _ui():
                adapter.show_message(TITLE, "The scan failed; the details are in the log.", error=True)

    def _run(self) -> None:
        user_only = _read_bool("userBuffersOnly")
        limit = _read_int("maxFunctions")
        functions = list(getattr(self.bv, "functions", None) or [])
        analyzed = 0
        hits: List[Tuple[str, FindResult]] = []
        total_findings = 0
        for index, func in enumerate(functions):
            if self.cancelled:
                adapter.log("warn", "scan cancelled")
                return
            if analyzed >= limit:
                adapter.log("warn", f"scan stopped at the function cap ({limit}); at least {len(functions)} "
                                    f"functions exist")
                break
            analyzed += 1
            if index % 64 == 0:
                self.progress = f"{TITLE}: {index}/{len(functions)} functions"
            try:
                result = adapter.analyze_hlil_function(self.bv, func)
            except Exception as exc:
                adapter.log("debug", f"could not analyze {adapter.function_label(func)}: {exc}")
                continue
            kept = _kept(result, user_only)
            if kept:
                name = adapter.function_label(func)
                hits.append((name, FindResult(findings=kept, truncated=result.truncated,
                                              address_classes=result.address_classes, notes=list(result.notes or []))))
                total_findings += len(kept)
        self.results = hits
        self._present(hits, analyzed, total_findings)
        self.completed = True

    def _present(self, hits: List[Tuple[str, FindResult]], analyzed: int, total: int) -> None:
        if not hits:
            _notify(f"No user-buffer double fetch found across {analyzed} function(s).")
            return
        adapter.log("info", f"{total} double-fetch triple(s) across {len(hits)} function(s) of {analyzed} scanned")
        if not _ui():
            for name, result in hits:
                adapter.log("info", text_report(result, name))
            return
        parts: List[str] = [f"# {TITLE}", "", f"**{total}** double-fetch triple(s) in **{len(hits)}** of "
                            f"{analyzed} function(s) scanned.", ""]
        for name, result in hits:
            parts.append(markdown_report(result, name))
            parts.append("")
        self.bv.show_markdown_report(f"{TITLE}: scan", "\n".join(parts), "\n\n".join(
            text_report(result, name) for name, result in hits))


def cmd_scan_view(bv: Any) -> Optional[_ScanTask]:
    """Command: scan every function of the view for user-buffer double fetches."""
    if bv is None:
        return None
    task = _ScanTask(bv)
    task.start()
    return task


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            if _ui():
                adapter.show_message(TITLE, "The command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _safe_check(check: Callable[..., Any]) -> Callable[..., bool]:
    @functools.wraps(check)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(check(*args))
        except Exception:
            return False

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _valid_function(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None


#: ``(context, menu path, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    ("function", MENU + "Find Double Fetches in This Function",
     "Flag validate-then-reopen double fetches of a user buffer in this function", cmd_this_function,
     _valid_function),
    ("view", MENU + "Scan All Functions for Double Fetches",
     "Flag validate-then-reopen double fetches of a user buffer across the whole view", cmd_scan_view, _valid_view),
)


def _register_commands() -> None:
    registrars = {
        "view": PluginCommand.register,
        "function": PluginCommand.register_for_function,
    }
    for context, name, description, action, is_valid in COMMANDS:
        registrars[context](name, description, _safe(action), _safe_check(is_valid))


def register() -> bool:
    """Register settings and commands once; later calls do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"settings unavailable, using defaults: {exc}")
    _register_commands()
    return True
