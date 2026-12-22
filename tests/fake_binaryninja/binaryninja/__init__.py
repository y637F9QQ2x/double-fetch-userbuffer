"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names this plugin touches exist here.  Signatures, property names and
enum values follow the Binary Ninja 6.0 Python API (``tests/test_api_conformance.py``
compares them with a local installation when one is available).  No code,
message or documentation text of Binary Ninja is copied; every class only
records what the tests need.
"""

from __future__ import annotations

import enum
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

__version__ = "6.0.0-fake"
FAKE = True

# ---------------------------------------------------------------------------
# logging
# ---------------------------------------------------------------------------

LOG: List[Tuple[str, str, str]] = []


def _log(level: str, text: Any, logger: str = "") -> None:
    LOG.append((level, str(text), logger))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


# ---------------------------------------------------------------------------
# enums (values copied from binaryninja/enums.py)
# ---------------------------------------------------------------------------


class HighLevelILOperation(enum.IntEnum):
    HLIL_NOP = 0
    HLIL_BLOCK = 1
    HLIL_IF = 2
    HLIL_WHILE = 3
    HLIL_RET = 11
    HLIL_VAR_INIT = 16
    HLIL_ASSIGN = 17
    HLIL_VAR = 21
    HLIL_STRUCT_FIELD = 22
    HLIL_ARRAY_INDEX = 23
    HLIL_DEREF = 25
    HLIL_DEREF_FIELD = 26
    HLIL_ADDRESS_OF = 27
    HLIL_CONST = 30
    HLIL_CONST_PTR = 32
    HLIL_EXTERN_PTR = 33
    HLIL_IMPORT = 35
    HLIL_ADD = 36
    HLIL_SX = 63
    HLIL_ZX = 64
    HLIL_LOW_PART = 65
    HLIL_CALL = 66
    HLIL_CMP_E = 67
    HLIL_CMP_NE = 68
    HLIL_CMP_ULT = 70
    HLIL_TAILCALL = 81


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class Endianness(enum.IntEnum):
    LittleEndian = 0
    BigEndian = 1


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ---------------------------------------------------------------------------
# environment
# ---------------------------------------------------------------------------

UI_ENABLED = False


def core_ui_enabled() -> bool:
    return UI_ENABLED


# ---------------------------------------------------------------------------
# settings
# ---------------------------------------------------------------------------

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue", "precision",
    "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden", "requiresRestart",
    "uiSelectionAction", "quickSettingsGroup",
}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []
    fail_reads = False

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self._instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if key in Settings.schema:
            return False
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        Settings.schema[key] = props
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        group = key.split(".", 1)[0]
        if "." not in key or group not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str):
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" in props and props["default"] is not None:
            expected = _SETTING_TYPES[props["type"]]
            default = props["default"]
            if isinstance(default, bool) and props["type"] != "boolean":
                return "default has the wrong type"
            if not isinstance(default, expected):
                return "default has the wrong type"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if Settings.fail_reads:
            raise RuntimeError("settings backend failure")
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default")
        return None

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key))

    def get_string(self, key: str, resource: Any = None) -> str:
        value = self._get(key)
        return "" if value is None else str(value)

    def get_integer(self, key: str, resource: Any = None) -> int:
        value = self._get(key)
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        if key not in Settings.schema or Settings.schema[key]["type"] != "boolean" or not isinstance(value, bool):
            return False
        Settings.values[key] = value
        return True

    def set_integer(self, key: str, value: int, resource: Any = None,
                    scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        if key not in Settings.schema or Settings.schema[key]["type"] != "number":
            return False
        if not isinstance(value, int) or isinstance(value, bool):
            return False
        Settings.values[key] = value
        return True

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []
        cls.fail_reads = False


# ---------------------------------------------------------------------------
# plugin commands
# ---------------------------------------------------------------------------


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def _add(cls, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("view", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any],
                              is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("function", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any],
                             is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("address", name, description, action, is_valid)

    @classmethod
    def register_for_high_level_il_instruction(cls, name: str, description: str, action: Callable[..., Any],
                                               is_valid: Optional[Callable[..., bool]] = None) -> None:
        cls._add("instruction", name, description, action, is_valid)

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


# ---------------------------------------------------------------------------
# background tasks (synchronous in the fake)
# ---------------------------------------------------------------------------


class BackgroundTaskThread:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self.progress = initial_progress_text
        self.can_cancel = can_cancel
        self.cancelled = False
        self.finished = False

    def start(self) -> None:
        self.run()
        self.finished = True

    def run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def cancel(self) -> None:
        self.cancelled = True


# ---------------------------------------------------------------------------
# interaction
# ---------------------------------------------------------------------------

MESSAGES: List[Tuple[str, str, Any, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []
RESPONSES: Dict[str, List[Any]] = {}


def queue_response(kind: str, value: Any) -> None:
    RESPONSES.setdefault(kind, []).append(value)


def _answer(kind: str, default: Any = None) -> Any:
    queue = RESPONSES.get(kind)
    return queue.pop(0) if queue else default


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, buttons, icon))
    return _answer("message_box", MessageBoxButtonResult.OKButton)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


# ---------------------------------------------------------------------------
# symbols, variables, architecture
# ---------------------------------------------------------------------------


class Symbol:
    def __init__(self, address: int, name: str, short_name: Optional[str] = None) -> None:
        self.address = address
        self.name = name
        self.short_name = short_name or name


class Architecture:
    def __init__(self, name: str = "x86_64", endianness: Endianness = Endianness.LittleEndian) -> None:
        self.name = name
        self.endianness = endianness


class Variable:
    def __init__(self, name: str, var_type: Any = None) -> None:
        self.name = name
        self._type = var_type

    @property
    def type(self) -> Any:
        if isinstance(self._type, Exception):
            raise self._type
        return self._type


# ---------------------------------------------------------------------------
# High Level IL
# ---------------------------------------------------------------------------


class HighLevelILFunction:
    def __init__(self, source_func: Any = None) -> None:
        self._source_function = source_func
        self._exprs: List["HighLevelILInstruction"] = []
        self.root: Optional["HighLevelILInstruction"] = None

    @property
    def source_function(self) -> Any:
        return self._source_function

    def _add(self, instr: "HighLevelILInstruction") -> int:
        self._exprs.append(instr)
        return len(self._exprs) - 1

    @property
    def instructions(self) -> List["HighLevelILInstruction"]:
        return [self.root] if self.root is not None else []


class HighLevelILInstruction:
    operation = HighLevelILOperation.HLIL_NOP

    def __init__(self, function: HighLevelILFunction, address: int = 0, size: int = 0) -> None:
        self.function = function
        self.address = address
        self.size = size
        self.expr_index = function._add(self)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return []

    @property
    def operands(self) -> List[Any]:
        return [operand for _, operand, _ in self.detailed_operands]


class HighLevelILConst(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_CONST

    def __init__(self, function: HighLevelILFunction, constant: int, size: int = 4, address: int = 0) -> None:
        super().__init__(function, address, size)
        self.constant = constant

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("constant", self.constant, "int")]


class HighLevelILConstPtr(HighLevelILConst):
    operation = HighLevelILOperation.HLIL_CONST_PTR


class HighLevelILImport(HighLevelILConst):
    """An import-slot reference (``constant`` is the slot address), the call target of an imported routine."""

    operation = HighLevelILOperation.HLIL_IMPORT


class HighLevelILExternPtr(HighLevelILConst):
    operation = HighLevelILOperation.HLIL_EXTERN_PTR

    def __init__(self, function: HighLevelILFunction, constant: int, offset: int = 0, size: int = 8,
                 address: int = 0) -> None:
        super().__init__(function, constant, size, address)
        self.offset = offset

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("constant", self.constant, "int"), ("offset", self.offset, "int")]


class HighLevelILVar(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_VAR

    def __init__(self, function: HighLevelILFunction, var: Variable, address: int = 0, size: int = 8) -> None:
        super().__init__(function, address, size)
        self.var = var

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("var", self.var, "Variable")]


class _Unary(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, src: HighLevelILInstruction, size: int = 4,
                 address: int = 0) -> None:
        super().__init__(function, address, size)
        self.src = src

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "HighLevelILInstruction")]


class HighLevelILZx(_Unary):
    operation = HighLevelILOperation.HLIL_ZX


class HighLevelILSx(_Unary):
    operation = HighLevelILOperation.HLIL_SX


class HighLevelILLowPart(_Unary):
    operation = HighLevelILOperation.HLIL_LOW_PART


class HighLevelILDeref(_Unary):
    operation = HighLevelILOperation.HLIL_DEREF


class HighLevelILAddressOf(_Unary):
    operation = HighLevelILOperation.HLIL_ADDRESS_OF


class _Binary(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, left: HighLevelILInstruction, right: HighLevelILInstruction,
                 size: int = 4, address: int = 0) -> None:
        super().__init__(function, address, size)
        self.left = left
        self.right = right

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("left", self.left, "HighLevelILInstruction"), ("right", self.right, "HighLevelILInstruction")]


class HighLevelILAdd(_Binary):
    operation = HighLevelILOperation.HLIL_ADD


class HighLevelILCmpE(_Binary):
    operation = HighLevelILOperation.HLIL_CMP_E


class HighLevelILCmpNe(_Binary):
    operation = HighLevelILOperation.HLIL_CMP_NE


class HighLevelILCmpUlt(_Binary):
    operation = HighLevelILOperation.HLIL_CMP_ULT


class HighLevelILAssign(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_ASSIGN

    def __init__(self, function: HighLevelILFunction, dest: HighLevelILInstruction, src: HighLevelILInstruction,
                 address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.dest = dest
        self.src = src

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "HighLevelILInstruction"), ("src", self.src, "HighLevelILInstruction")]


class HighLevelILVarInit(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_VAR_INIT

    def __init__(self, function: HighLevelILFunction, dest: Variable, src: HighLevelILInstruction,
                 address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.dest = dest
        self.src = src

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "Variable"), ("src", self.src, "HighLevelILInstruction")]


class _FieldAccess(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, src: HighLevelILInstruction, offset: int,
                 member_index: Optional[int] = None, size: int = 4, address: int = 0) -> None:
        super().__init__(function, address, size)
        self.src = src
        self.offset = offset
        self.member_index = member_index

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "HighLevelILInstruction"), ("offset", self.offset, "int"),
                ("member_index", self.member_index, "Optional[int]")]


class HighLevelILStructField(_FieldAccess):
    operation = HighLevelILOperation.HLIL_STRUCT_FIELD


class HighLevelILDerefField(_FieldAccess):
    operation = HighLevelILOperation.HLIL_DEREF_FIELD


class HighLevelILArrayIndex(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_ARRAY_INDEX

    def __init__(self, function: HighLevelILFunction, src: HighLevelILInstruction, index: HighLevelILInstruction,
                 size: int = 4, address: int = 0) -> None:
        super().__init__(function, address, size)
        self.src = src
        self.index = index

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "HighLevelILInstruction"), ("index", self.index, "HighLevelILInstruction")]


class _CallBase(HighLevelILInstruction):
    def __init__(self, function: HighLevelILFunction, dest: HighLevelILInstruction,
                 params: Sequence[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.dest = dest
        self.params = list(params)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("dest", self.dest, "HighLevelILInstruction"), ("params", self.params, "List[HighLevelILInstruction]")]


class HighLevelILCall(_CallBase):
    operation = HighLevelILOperation.HLIL_CALL


class HighLevelILTailcall(_CallBase):
    operation = HighLevelILOperation.HLIL_TAILCALL


class HighLevelILRet(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_RET

    def __init__(self, function: HighLevelILFunction, src: Sequence[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.src = list(src)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("src", self.src, "List[HighLevelILInstruction]")]


class HighLevelILBlock(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_BLOCK

    def __init__(self, function: HighLevelILFunction, body: Sequence[HighLevelILInstruction], address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.body = list(body)

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("body", self.body, "List[HighLevelILInstruction]")]


class HighLevelILIf(HighLevelILInstruction):
    operation = HighLevelILOperation.HLIL_IF

    def __init__(self, function: HighLevelILFunction, condition: HighLevelILInstruction,
                 true: HighLevelILInstruction, false: Optional[HighLevelILInstruction] = None,
                 address: int = 0) -> None:
        super().__init__(function, address, 0)
        self.condition = condition
        self.true = true
        self.false = false

    @property
    def detailed_operands(self) -> List[Tuple[str, Any, str]]:
        return [("condition", self.condition, "HighLevelILInstruction"), ("true", self.true, "HighLevelILInstruction"),
                ("false", self.false, "HighLevelILInstruction")]


# ---------------------------------------------------------------------------
# functions and binary views
# ---------------------------------------------------------------------------


class FileMetadata:
    def __init__(self, filename: str = "sample.sys", session_id: int = 1) -> None:
        self.filename = filename
        self.session_id = session_id


class Function:
    def __init__(self, view: "BinaryView", start: int = 0, name: str = "sub", size: int = 0x100) -> None:
        self._view = view
        self._start = start
        self._name = name
        self.size = size
        self.parameter_vars: List[Variable] = []
        self._hlil = HighLevelILFunction(self)

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def start(self) -> int:
        return self._start

    @property
    def name(self) -> str:
        return self._name

    @property
    def hlil(self) -> HighLevelILFunction:
        return self._hlil


class BinaryView:
    def __init__(self, data: bytes = b"", start: int = 0, filename: str = "sample.sys", session_id: int = 1,
                 view_type: str = "PE") -> None:
        self._data = bytearray(data)
        self._start = start
        self._file = FileMetadata(filename, session_id)
        self._view_type = view_type
        self.arch = Architecture()
        self._functions: List[Function] = []
        self._symbols: Dict[int, Symbol] = {}
        self._functions_at: Dict[int, Function] = {}
        self.reports: List[Tuple[str, str, str]] = []

    @property
    def file(self) -> FileMetadata:
        return self._file

    @property
    def view_type(self) -> str:
        return self._view_type

    @property
    def start(self) -> int:
        return self._start

    @property
    def functions(self) -> List[Function]:
        return list(self._functions)

    def add_function(self, start: int = 0, name: str = "sub", size: int = 0x100) -> Function:
        function = Function(self, start, name, size)
        self._functions.append(function)
        self._functions_at[start] = function
        return function

    def read(self, addr: int, length: int) -> bytes:
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data) or length <= 0:
            return b""
        return bytes(self._data[offset:offset + length])

    def define_symbol(self, address: int, name: str) -> Symbol:
        symbol = Symbol(address, name)
        self._symbols[address] = symbol
        return symbol

    def get_symbol_at(self, addr: int, platform: Any = None) -> Optional[Symbol]:
        return self._symbols.get(addr)

    def get_function_at(self, addr: int, platform: Any = None) -> Optional[Function]:
        return self._functions_at.get(addr)

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        self.reports.append((title, contents, plaintext))


# ---------------------------------------------------------------------------
# test helpers
# ---------------------------------------------------------------------------


def _reset() -> None:
    global UI_ENABLED
    LOG.clear()
    MESSAGES.clear()
    REPORTS.clear()
    RESPONSES.clear()
    Settings._reset()
    PluginCommand._reset()
    UI_ENABLED = False


def reset() -> None:
    _reset()
