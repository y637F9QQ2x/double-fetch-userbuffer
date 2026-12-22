"""Binary Ninja glue: turn a function's High Level IL into the core's fact record.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.
Everything here only COLLECTS facts from Binary Ninja objects - which pointer a
load dereferences, which branch condition checks which value, which call is a
sink, where a pointer comes from - and hands a plain ``dict`` to the pure core,
which makes every decision.  The dict is exactly the ``func`` record the
orchestrator tool ``double_fetch_userbuffer`` consumes, so the same facts drive
both the Binary Ninja command and the headless workflow.

The High Level IL walk is bounded (depth and node caps) and never recurses in
Python; a value supplied by the caller's own Binary Ninja MCP deep verbs is
preferred when present.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

import binaryninja
from binaryninja import HighLevelILOperation

from .core.detect import analyze_function
from .core.fetches import FindResult

__all__ = [
    "LOGGER_NAME",
    "MAX_DEPTH",
    "MAX_NODES",
    "analyze_hlil_function",
    "facts_for_function",
    "function_label",
    "log",
    "show_message",
    "show_report",
    "ui_enabled",
]

LOGGER_NAME = "User-Buffer Double-Fetch Finder"
#: Deepest the IL walk descends (matches the core recursion cap).
MAX_DEPTH = 64
#: Most IL nodes one function walk visits before it stops (and reports "at least N").
MAX_NODES = 200_000
#: Most guard conditions / sink parameters recorded per node.
MAX_FANOUT = 64

_OP = HighLevelILOperation
_LOADS = frozenset({_OP.HLIL_DEREF, _OP.HLIL_DEREF_FIELD})
_FIELDS = frozenset({_OP.HLIL_STRUCT_FIELD, _OP.HLIL_DEREF_FIELD})
_CASTS = frozenset({_OP.HLIL_ZX, _OP.HLIL_SX, _OP.HLIL_LOW_PART})
_CONSTS = frozenset({_OP.HLIL_CONST, _OP.HLIL_CONST_PTR})
#: Call-target nodes whose ``constant`` is the callee (or its import slot) address.  A call to an imported
#: routine (ExAllocatePool2, FltCreateFileEx2, ...) in a PE driver has an HLIL_IMPORT destination.
_CALL_TARGET_CONSTS = _CONSTS | frozenset({_OP.HLIL_IMPORT, _OP.HLIL_EXTERN_PTR})
_CALLS = frozenset({_OP.HLIL_CALL, _OP.HLIL_TAILCALL})
_VALUE_NODES = _LOADS | frozenset({_OP.HLIL_VAR})

#: Calls whose name-argument opens or reopens an object by a user-supplied path.
_OPEN_SINKS = frozenset({
    "fltcreatefileex2", "fltcreatefileex", "fltcreatefile", "iocreatefileex", "iocreatefilespecifydeviceobjecthint",
    "iocreatefile", "ntcreatefile", "zwcreatefile", "ntopenfile", "zwopenfile", "obopenobjectbyname",
    "iocreatefileex2",
})
#: Calls that copy a buffer using a re-read length or source.
_COPY_SINKS = frozenset({"memcpy", "memmove", "rtlcopymemory", "rtlmovememory", "rtlcopybytes", "copymemory"})
#: Calls that allocate using a re-read size.
_ALLOC_SINKS = frozenset({
    "exallocatepool2", "exallocatepool3", "exallocatepoolwithtag", "exallocatepoolzero", "rtlallocateheap",
    "mmallocatenonpagedpool",
})
#: Calls that produce a user-mutable carrier, and the carrier tag they imply.
_CARRIER_CALLS: Tuple[Tuple[str, str], ...] = (
    ("mmmaplockedpagesspecifycache", "mdl"),
    ("mmmaplockedpages", "mdl"),
    ("mmgetsystemaddressformdlsafe", "mdl"),
    ("mmgetmdlvirtualaddress", "mdl"),
    ("fltgetfilenameinformation", "nameinfo"),
    ("fltgetfilenameinformationunsafe", "nameinfo"),
    ("alpcgetmessageattribute", "alpc"),
    ("zwmapviewofsection", "alpc"),
    ("mmmapviewofsection", "alpc"),
)
#: Calls that capture user data into a private kernel copy (the safe shape).
_PRIVATE_CALLS = frozenset({
    "exallocatepool2", "exallocatepool3", "exallocatepoolwithtag", "exallocatepoolzero", "rtlallocateheap",
})
#: Variable / type name fragments that mark a raw user pointer carrier, and the carrier they imply.
_USER_TYPE_HINTS: Tuple[Tuple[str, str], ...] = (
    ("type3inputbuffer", "type3"),
    ("userbuffer", "userbuffer"),
    ("systemargument", "type3"),
)


# --------------------------------------------------------------------------- logging / UI


def log(level: str, message: str) -> None:
    writer = {"debug": binaryninja.log_debug, "info": binaryninja.log_info, "warn": binaryninja.log_warn,
              "error": binaryninja.log_error}.get(level, binaryninja.log_info)
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    check = getattr(binaryninja, "core_ui_enabled", None)
    try:
        return bool(check()) if callable(check) else False
    except Exception:  # a UI probe must never break a command
        return False


def show_message(title: str, text: str, *, error: bool = False, warning: bool = False) -> None:
    if error:
        icon = binaryninja.MessageBoxIcon.ErrorIcon
    elif warning:
        icon = binaryninja.MessageBoxIcon.WarningIcon
    else:
        icon = binaryninja.MessageBoxIcon.InformationIcon
    binaryninja.show_message_box(title, text, binaryninja.MessageBoxButtonSet.OKButtonSet, icon)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    shower = getattr(bv, "show_markdown_report", None) if bv is not None else None
    if callable(shower):
        shower(title, markdown, plaintext)
    else:
        binaryninja.show_markdown_report(title, markdown, plaintext)


# --------------------------------------------------------------------------- small helpers


def function_label(func: Any) -> str:
    """A readable name for ``func`` (its symbol name, else its start address)."""
    name = getattr(func, "name", None)
    if isinstance(name, str) and name:
        return name
    start = getattr(func, "start", None)
    return f"sub_{start:x}" if isinstance(start, int) and not isinstance(start, bool) else "function"


def _var_name(var: Any) -> str:
    name = getattr(var, "name", None)
    if isinstance(name, str) and name:
        return name
    return f"var@{id(var):x}"


def _type_name(type_obj: Any) -> str:
    if type_obj is None:
        return ""
    try:
        return str(type_obj)
    except Exception:
        return ""


def _safe_op(instr: Any) -> Any:
    try:
        return instr.operation
    except Exception:
        return None


def _is_instr(value: Any) -> bool:
    return hasattr(value, "operation") and hasattr(value, "expr_index")


def _const_value(expr: Any) -> Optional[int]:
    try:
        if expr is not None and expr.operation in _CONSTS:
            value = expr.constant
            if isinstance(value, int) and not isinstance(value, bool):
                return value
    except Exception:
        return None
    return None


def _strip_casts(expr: Any, depth: int = 0) -> Any:
    while expr is not None and depth < MAX_DEPTH:
        try:
            if expr.operation not in _CASTS:
                break
            expr = expr.src
        except Exception:
            break
        depth += 1
    return expr


def _ptr_token(expr: Any, depth: int = 0) -> Optional[str]:
    """A stable token for a pointer value, so two loads of the same address share a base id."""
    if expr is None or depth >= MAX_DEPTH:
        return None
    expr = _strip_casts(expr, depth)
    if expr is None:
        return None
    op = _safe_op(expr)
    if op is None:
        return None
    try:
        if op == _OP.HLIL_VAR:
            return f"var:{_var_name(expr.var)}"
        if op in _CONSTS:
            return f"const:{expr.constant:#x}"
        if op == _OP.HLIL_ADD:
            left = _ptr_token(expr.left, depth + 1)
            right = _const_value(expr.right)
            if left is not None and right is not None:
                return f"{left}+{right:#x}"
            if left is not None:
                return f"{left}+?"
        if op == _OP.HLIL_DEREF:
            inner = _ptr_token(expr.src, depth + 1)
            return f"deref({inner})" if inner is not None else None
        if op in _FIELDS:
            inner = _ptr_token(expr.src, depth + 1)
            offset = getattr(expr, "offset", 0)
            return f"fld({inner},{offset:#x})" if inner is not None else None
        if op == _OP.HLIL_ADDRESS_OF:
            inner = _ptr_token(expr.src, depth + 1)
            return f"addr({inner})" if inner is not None else None
    except Exception:
        return None
    return f"expr:{getattr(expr, 'expr_index', id(expr))}"


def _root_var(expr: Any, depth: int = 0) -> Optional[str]:
    """The name of the variable a pointer expression is ultimately rooted at (None when it is not)."""
    if expr is None or depth >= MAX_DEPTH:
        return None
    expr = _strip_casts(expr, depth)
    if expr is None:
        return None
    op = _safe_op(expr)
    try:
        if op == _OP.HLIL_VAR:
            return _var_name(expr.var)
        if op == _OP.HLIL_ADD:
            return _root_var(expr.left, depth + 1) or _root_var(expr.right, depth + 1)
        if op in _FIELDS or op in (_OP.HLIL_DEREF, _OP.HLIL_ADDRESS_OF):
            return _root_var(expr.src, depth + 1)
    except Exception:
        return None
    return None


def _callee_name(bv: Any, call: Any) -> str:
    """Lower-cased name of a call's target (empty when it cannot be resolved)."""
    dest = getattr(call, "dest", None)
    if dest is None:
        return ""
    op = _safe_op(dest)
    try:
        if op in _CALL_TARGET_CONSTS:
            address = dest.constant
            getter = getattr(bv, "get_symbol_at", None) if bv is not None else None
            symbol = getter(address) if callable(getter) else None
            name = getattr(symbol, "name", None) or getattr(symbol, "short_name", None)
            if not name:
                fn_getter = getattr(bv, "get_function_at", None) if bv is not None else None
                function = fn_getter(address) if callable(fn_getter) else None
                name = getattr(function, "name", None)
            if isinstance(name, str) and name:
                return name.lower()
        if op == _OP.HLIL_VAR:
            return _var_name(dest.var).lower()
    except Exception:
        return ""
    return ""


def _bare_callee(callee: str) -> str:
    """A callee name without a ``@N`` decoration, leading underscores, or an import-slot ``__imp_`` prefix."""
    base = callee.split("@", 1)[0].lstrip("_")
    if base.startswith("imp_"):
        base = base[len("imp_"):].lstrip("_")
    return base


def _sink_kind(callee: str) -> Optional[str]:
    base = _bare_callee(callee)
    if base in _OPEN_SINKS:
        return "open"
    if base in _COPY_SINKS:
        return "copy"
    if base in _ALLOC_SINKS:
        return "length"
    return None


class _Builder:
    """Walks one function's High Level IL once and accumulates the core fact record.

    The walk is a single explicit-stack pass (no Python recursion).  It records
    every load as a memory access, every call to a known sink, and each
    ``if`` as a guard whose condition value-nodes dominate the loads and sink
    parameters inside its branches.  Variable def/use is tracked so the core can
    tie a guard to the load it checks and a sink to the load that feeds it.
    """

    def __init__(self, bv: Any, func: Any) -> None:
        self.bv = bv
        self.func = func
        self.mem_accesses: List[Dict[str, Any]] = []
        self.sinks: List[Dict[str, Any]] = []
        self.guards: List[Dict[str, Any]] = []
        self.origin: Dict[str, str] = {}
        self.carriers: Dict[str, str] = {}
        #: var name -> value node that first produced its value (a load node when it holds a load).
        self._var_value: Dict[str, Any] = {}
        #: var name -> node ids that read or define it (for the def/use chains).
        self._var_nodes: Dict[str, List[Any]] = {}
        #: var name -> (origin, carrier) learned from its defining call or parameter type.
        self._var_origin: Dict[str, Tuple[str, str]] = {}
        #: base id -> the root variable its pointer is rooted at (resolved to an origin after the walk).
        self._base_root: Dict[str, str] = {}
        self._visited = 0
        self._truncated = False
        self._depth_capped = False
        self._sink_fanout_capped = False
        self._guard_fanout_capped = False
        self._dominated_capped = False
        #: "at least N" notes for every IL-walk cap that dropped data (merged into the report).
        self.notes: List[str] = []

    # -- variable bookkeeping ------------------------------------------------

    def _note_var(self, name: str, node: Any) -> None:
        nodes = self._var_nodes.setdefault(name, [])
        if len(nodes) < MAX_NODES:
            nodes.append(node)

    def _classify_parameters(self) -> None:
        params = getattr(self.func, "parameter_vars", None)
        try:
            items = list(params) if params is not None else []
        except Exception:
            items = []
        for var in items:
            name = _var_name(var)
            text = (name + " " + _type_name(getattr(var, "type", None))).lower()
            for needle, tag in _USER_TYPE_HINTS:
                if needle in text:
                    self._var_origin[name] = ("user", tag)
                    break

    def _learn_source(self, name: str, src: Any) -> None:
        """Record where a variable's value comes from, from its defining expression."""
        stripped = _strip_casts(src)
        op = _safe_op(stripped)
        if op is None:
            return
        if op in _CALLS:
            callee = _bare_callee(_callee_name(self.bv, stripped))
            for needle, tag in _CARRIER_CALLS:
                if needle in callee:
                    self._var_origin[name] = ("user", tag)
                    return
            if any(needle in callee for needle in _PRIVATE_CALLS):
                self._var_origin[name] = ("kernel", "private")
                return
        parent = _root_var(stripped)
        if parent is not None and parent in self._var_origin:
            self._var_origin[name] = self._var_origin[parent]

    # -- node collection -----------------------------------------------------

    def _children(self, instr: Any) -> List[Any]:
        try:
            operands = instr.detailed_operands
        except Exception:
            return []
        children: List[Any] = []
        for _name, operand, _kind in operands:
            if _is_instr(operand):
                children.append(operand)
            elif isinstance(operand, list):
                children.extend(item for item in operand if _is_instr(item))
        return children

    def _value_nodes_in(self, root: Any) -> List[Any]:
        """Load and variable-read node ids anywhere inside ``root`` (read-only, bounded)."""
        found: List[Any] = []
        stack = [(root, 0)]
        while stack and len(found) < MAX_NODES:
            current, level = stack.pop()
            if current is None or level >= MAX_DEPTH or not _is_instr(current):
                continue
            if _safe_op(current) in _VALUE_NODES:
                found.append(current.expr_index)
            for child in self._children(current):
                stack.append((child, level + 1))
        return found

    def _record_load(self, instr: Any) -> None:
        try:
            node = instr.expr_index
            base = _ptr_token(instr.src)
            offset = getattr(instr, "offset", 0) if instr.operation == _OP.HLIL_DEREF_FIELD else 0
        except Exception:
            return
        if base is None:
            return
        self.mem_accesses.append({"node": node, "base": base, "offset": int(offset)})
        root = _root_var(instr.src)
        if root is not None and base not in self._base_root:
            # Origin is resolved after the walk: the assignment that classifies the pointer may be
            # visited after this load (the walk is a depth-first stack, not source order).
            self._base_root[base] = root

    def _record_sink(self, call: Any) -> None:
        kind = _sink_kind(_callee_name(self.bv, call))
        if kind is None:
            return
        try:
            params = list(call.params)
        except Exception:
            params = []
        nodes: List[Any] = []
        for param in params:
            nodes.extend(self._value_nodes_in(param))
            if len(nodes) > MAX_FANOUT:
                self._sink_fanout_capped = True
                break
        for node in nodes[:MAX_FANOUT]:
            self.sinks.append({"node": node, "kind": kind})

    def _record_guard(self, instr: Any) -> None:
        condition = getattr(instr, "condition", None)
        if condition is None:
            return
        on_nodes = self._value_nodes_in(condition)
        if not on_nodes:
            return
        branch_nodes: List[Any] = []
        for branch_name in ("true", "false"):
            branch = getattr(instr, branch_name, None)
            if branch is not None:
                branch_nodes.extend(self._value_nodes_in(branch))
        if not branch_nodes:
            return
        if len(branch_nodes) > MAX_NODES:
            self._dominated_capped = True
        if len(on_nodes) > MAX_FANOUT:
            self._guard_fanout_capped = True
        dominated = branch_nodes[:MAX_NODES]
        for on_node in on_nodes[:MAX_FANOUT]:
            self.guards.append({"on_node": on_node, "dominates": dominated})

    def _value_node(self, expr: Any) -> Any:
        stripped = _strip_casts(expr)
        try:
            return stripped.expr_index
        except Exception:
            return getattr(expr, "expr_index", None)

    def _record_assign(self, dest: Any, src: Any, node: Any, is_var: bool) -> None:
        name: Optional[str] = None
        if is_var and dest is not None:
            name = _var_name(dest)
        elif dest is not None and _is_instr(dest) and _safe_op(dest) == _OP.HLIL_VAR:
            name = _var_name(dest.var)
        if name is None:
            return
        self._note_var(name, node.expr_index)
        if src is not None:
            self._var_value[name] = self._value_node(src)
            self._learn_source(name, src)

    def _walk(self, root: Any) -> None:
        stack = [(root, 0)]
        while stack:
            instr, depth = stack.pop()
            if instr is None or not _is_instr(instr):
                continue
            if depth >= MAX_DEPTH:
                self._depth_capped = True
                continue
            self._visited += 1
            if self._visited > MAX_NODES:
                self._truncated = True
                return
            op = _safe_op(instr)
            if op == _OP.HLIL_VAR_INIT:
                self._record_assign(getattr(instr, "dest", None), getattr(instr, "src", None), instr, is_var=True)
            elif op == _OP.HLIL_ASSIGN:
                self._record_assign(getattr(instr, "dest", None), getattr(instr, "src", None), instr, is_var=False)
            elif op == _OP.HLIL_VAR:
                self._note_var(_var_name(instr.var), instr.expr_index)
            elif op in _LOADS:
                self._record_load(instr)
            elif op in _CALLS:
                self._record_sink(instr)
            elif op == _OP.HLIL_IF:
                self._record_guard(instr)
            for child in self._children(instr):
                stack.append((child, depth + 1))

    def _defuse(self) -> List[Dict[str, Any]]:
        chains: List[Dict[str, Any]] = []
        for name, nodes in self._var_nodes.items():
            uses = list(dict.fromkeys(nodes))
            representative = self._var_value.get(name)
            if representative is None:
                if not uses:
                    continue
                representative, uses = uses[0], uses[1:]
            chains.append({"def": representative, "uses": uses})
        return chains

    def build(self) -> Dict[str, Any]:
        self._classify_parameters()
        root = _hlil_root(self.func)
        if isinstance(root, list):
            for item in root:
                self._walk(item)
        elif root is not None:
            self._walk(root)
        for base, root_var in self._base_root.items():
            origin_carrier = self._var_origin.get(root_var)
            if origin_carrier is not None:
                origin, carrier = origin_carrier
                self.origin[base] = origin
                if carrier:
                    self.carriers[base] = carrier
        record: Dict[str, Any] = {
            "function": {"name": function_label(self.func), "address": getattr(self.func, "start", None)},
            "ssa_defuse": self._defuse(),
            "mem_accesses": self.mem_accesses,
            "guards": self.guards,
            "sinks": self.sinks,
            "base_origin": self.origin,
            "carriers": self.carriers,
        }
        if self._truncated:
            self.notes.append(f"at least {MAX_NODES} IL nodes (the IL walk stopped at its node cap)")
        if self._depth_capped:
            self.notes.append(f"IL nested deeper than {MAX_DEPTH} levels was not walked")
        if self._sink_fanout_capped:
            self.notes.append(f"at least {MAX_FANOUT} value nodes in one sink call's parameters "
                              f"(only the first {MAX_FANOUT} recorded)")
        if self._guard_fanout_capped:
            self.notes.append(f"at least {MAX_FANOUT} value nodes in one guard condition "
                              f"(only the first {MAX_FANOUT} recorded)")
        if self._dominated_capped:
            self.notes.append(f"at least {MAX_NODES} value nodes under one guard (only the first {MAX_NODES} "
                              f"recorded)")
        for note in self.notes:
            log("warn", f"{function_label(self.func)}: {note}")
        return record


def _hlil_root(func: Any) -> Any:
    """The High Level IL root of ``func`` (a root instruction, a list of them, or None)."""
    hlil = getattr(func, "hlil", None)
    if hlil is None:
        return None
    root = getattr(hlil, "root", None)
    if root is not None:
        return root
    instructions = getattr(hlil, "instructions", None)
    if instructions is not None:
        try:
            return list(instructions)
        except Exception:
            return None
    return None


def facts_for_function(bv: Any, func: Any) -> Dict[str, Any]:
    """Build the core fact record (the ``func`` dict) from a Binary Ninja function's High Level IL."""
    return _Builder(bv, func).build()


def analyze_hlil_function(bv: Any, func: Any) -> FindResult:
    """Build the facts for ``func`` and run the core double-fetch detector.

    Any IL-walk cap that dropped data is added to the result's notes and marks it truncated.
    """
    builder = _Builder(bv, func)
    result = analyze_function(builder.build())
    if builder.notes:
        result.notes.extend(builder.notes)
        result.truncated = True
    return result
