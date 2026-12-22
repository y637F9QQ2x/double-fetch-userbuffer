"""Check the Binary Ninja API surface the plugin uses against a real installation.

The real ``binaryninja`` package cannot be imported without a licensed core, so
its Python sources are parsed with ``ast`` instead.  The module is skipped when
no installation is found; set ``BN_PYTHON_DIR`` to point at one (the ``python``
directory of a Binary Ninja install).
"""

from __future__ import annotations

import ast
import inspect
import os

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    env = os.environ.get("BN_PYTHON_DIR")
    if env:
        yield os.path.dirname(env) if os.path.basename(env) == "binaryninja" else env
    for base_env in ("BN_INSTALL_DIR", "BN_PYTHON_API"):
        if os.environ.get(base_env):
            yield os.environ[base_env]
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja")
    yield r"C:\Program Files\Vector35\BinaryNinja"
    yield "/Applications/Binary Ninja.app/Contents/Resources"
    yield os.path.expanduser("~/binaryninja")
    yield "/opt/binaryninja"


def _api_dir():
    for base in _candidates():
        for path in (os.path.join(base, "python", "binaryninja"), os.path.join(base, "binaryninja"), base):
            if os.path.isfile(os.path.join(path, "__init__.py")) and os.path.isfile(os.path.join(path, "highlevelil.py")):
                return path
    return None


API = _api_dir()
if API is None:
    pytest.skip("no Binary Ninja installation found (set BN_PYTHON_DIR)", allow_module_level=True)

_TREES = {}


def tree(module):
    if module not in _TREES:
        with open(os.path.join(API, module), encoding="utf-8") as handle:
            _TREES[module] = ast.parse(handle.read())
    return _TREES[module]


def find_class(module, name):
    for node in ast.walk(tree(module)):
        if isinstance(node, ast.ClassDef) and node.name == name:
            return node
    raise AssertionError(f"{module}: class {name} not found")


def member(module, class_name, name):
    container = find_class(module, class_name).body if class_name else tree(module).body
    for node in container:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == name:
            return node
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node
    raise AssertionError(f"{module}: {class_name or '<module>'}.{name} not found")


def parameters(function):
    args = function.args
    names = [arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs]
    return [name for name in names if name not in ("self", "cls")]


# (module, class or None, member, expected leading parameters, or None for properties/attributes)
SIGNATURES = [
    ("plugin.py", "PluginCommand", "register", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "PluginCommand", "register_for_function", ["name", "description", "action", "is_valid"]),
    ("plugin.py", "BackgroundTaskThread", "__init__", ["initial_progress_text", "can_cancel"]),
    ("settings.py", "Settings", "register_group", ["group", "title"]),
    ("settings.py", "Settings", "register_setting", ["key", "properties"]),
    ("settings.py", "Settings", "contains", ["key"]),
    ("settings.py", "Settings", "get_bool", ["key", "resource"]),
    ("settings.py", "Settings", "get_integer", ["key", "resource"]),
    ("highlevelil.py", "HighLevelILInstruction", "operation", []),
    ("highlevelil.py", "HighLevelILInstruction", "expr_index", None),
    ("highlevelil.py", "HighLevelILInstruction", "detailed_operands", []),
    ("highlevelil.py", "HighLevelILInstruction", "address", None),
    ("highlevelil.py", "HighLevelILInstruction", "size", None),
    ("highlevelil.py", "HighLevelILFunction", "root", []),
    ("highlevelil.py", "HighLevelILFunction", "instructions", []),
    ("highlevelil.py", "HighLevelILFunction", "source_function", []),
    ("highlevelil.py", "HighLevelILConst", "constant", []),
    ("highlevelil.py", "HighLevelILImport", "constant", []),
    ("highlevelil.py", "HighLevelILExternPtr", "constant", []),
    ("highlevelil.py", "HighLevelILVar", "var", []),
    ("highlevelil.py", "HighLevelILUnaryBase", "src", []),
    ("highlevelil.py", "HighLevelILBinaryBase", "left", []),
    ("highlevelil.py", "HighLevelILBinaryBase", "right", []),
    ("highlevelil.py", "HighLevelILDerefField", "src", []),
    ("highlevelil.py", "HighLevelILDerefField", "offset", []),
    ("highlevelil.py", "HighLevelILDerefField", "member_index", []),
    ("highlevelil.py", "HighLevelILStructField", "src", []),
    ("highlevelil.py", "HighLevelILStructField", "offset", []),
    ("highlevelil.py", "HighLevelILArrayIndex", "src", []),
    ("highlevelil.py", "HighLevelILAssign", "dest", []),
    ("highlevelil.py", "HighLevelILAssign", "src", []),
    ("highlevelil.py", "HighLevelILVarInit", "dest", []),
    ("highlevelil.py", "HighLevelILVarInit", "src", []),
    ("highlevelil.py", "HighLevelILCall", "dest", []),
    ("highlevelil.py", "HighLevelILCall", "params", []),
    ("highlevelil.py", "HighLevelILTailcall", "dest", []),
    ("highlevelil.py", "HighLevelILTailcall", "params", []),
    ("highlevelil.py", "HighLevelILIf", "condition", []),
    ("highlevelil.py", "HighLevelILIf", "true", []),
    ("highlevelil.py", "HighLevelILIf", "false", []),
    ("highlevelil.py", "HighLevelILBlock", "body", []),
    ("variable.py", "Variable", "name", None),
    ("variable.py", "Variable", "type", []),
    ("function.py", "Function", "hlil", []),
    ("function.py", "Function", "start", []),
    ("function.py", "Function", "name", []),
    ("function.py", "Function", "parameter_vars", []),
    ("binaryview.py", "BinaryView", "read", ["addr", "length"]),
    ("binaryview.py", "BinaryView", "functions", []),
    ("binaryview.py", "BinaryView", "get_symbol_at", ["addr"]),
    ("binaryview.py", "BinaryView", "get_function_at", ["addr"]),
    ("binaryview.py", "BinaryView", "show_markdown_report", ["title", "contents", "plaintext"]),
    ("__init__.py", None, "core_ui_enabled", []),
    ("log.py", None, "log_debug", ["text"]),
    ("log.py", None, "log_info", ["text"]),
    ("log.py", None, "log_warn", ["text"]),
    ("log.py", None, "log_error", ["text"]),
    ("interaction.py", None, "show_message_box", ["title", "text"]),
    ("interaction.py", None, "show_markdown_report", ["title", "contents", "plaintext"]),
]

_FAKE_CLASS_NAMES = {name for _, name, _, _ in SIGNATURES if name}


@pytest.mark.parametrize("module, class_name, name, expected", SIGNATURES, ids=lambda value: str(value))
def test_real_api_signature(module, class_name, name, expected):
    node = member(module, class_name, name)
    if expected is None:
        return
    assert isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)), name
    assert parameters(node)[: len(expected)] == expected


_FAKE_ONLY = {("HighLevelILUnaryBase", "src"), ("HighLevelILBinaryBase", "left"), ("HighLevelILBinaryBase", "right")}


@pytest.mark.parametrize("module, class_name, name, expected", [s for s in SIGNATURES if s[3]],
                         ids=lambda value: str(value))
def test_fake_matches_real_signature(module, class_name, name, expected):
    if class_name and class_name not in dir(fake):
        return  # a real base class the fake folds into its concrete nodes
    owner = getattr(fake, class_name) if class_name else fake
    if not hasattr(owner, name):
        return
    target = getattr(owner, name)
    target = getattr(target, "fget", target)
    if not callable(target):
        return
    names = [p for p in inspect.signature(target).parameters if p not in ("self", "cls")]
    assert names[: len(expected)] == expected


def _enum_values(module, class_name):
    values = {}
    for node in find_class(module, class_name).body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    values[target.id] = node.value.value
    return values


@pytest.mark.parametrize("name", ["HighLevelILOperation", "MessageBoxButtonSet", "MessageBoxIcon",
                                  "MessageBoxButtonResult", "Endianness", "SettingsScope"])
def test_fake_enum_values_match(name):
    real = _enum_values("enums.py", name)
    for member_ in getattr(fake, name):
        assert real.get(member_.name) == member_.value, (name, member_.name)


def _star_exports():
    init = tree("__init__.py")
    names = {node.name for node in init.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module_tree = tree(f"{node.module}.py")
                declared = None
                for item in module_tree.body:
                    if isinstance(item, ast.Assign) and any(getattr(t, "id", None) == "__all__" for t in item.targets):
                        declared = {elt.value for elt in item.value.elts if isinstance(elt, ast.Constant)}
                for item in module_tree.body:
                    found = set()
                    if isinstance(item, (ast.FunctionDef, ast.ClassDef)):
                        found = {item.name}
                    elif isinstance(item, ast.ImportFrom):
                        found = {alias.asname or alias.name for alias in item.names}
                    elif isinstance(item, ast.Assign):
                        found = {t.id for t in item.targets if isinstance(t, ast.Name)}
                    names |= {n for n in found if not n.startswith("_") and (declared is None or n in declared)}
            else:
                names |= {alias.asname or alias.name for alias in node.names}
    return names


def test_plugin_uses_only_names_the_real_package_exports():
    referenced = set()
    for name in ("bn_adapter.py", "plugin.py"):
        with open(os.path.join(ROOT, "double_fetch_userbuffer", name), encoding="utf-8") as handle:
            module_tree = ast.parse(handle.read())
        for node in ast.walk(module_tree):
            if isinstance(node, ast.ImportFrom) and node.module == "binaryninja":
                referenced |= {alias.name for alias in node.names}
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "binaryninja":
                referenced.add(node.attr)
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr"
                    and node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "binaryninja"
                    and len(node.args) > 1 and isinstance(node.args[1], ast.Constant)):
                referenced.add(node.args[1].value)
    assert referenced, "the glue modules reference binaryninja"
    assert referenced <= _star_exports(), sorted(referenced - _star_exports())


def test_hlil_operation_names_used_by_the_adapter_exist():
    real = _enum_values("enums.py", "HighLevelILOperation")
    with open(os.path.join(ROOT, "double_fetch_userbuffer", "bn_adapter.py"), encoding="utf-8") as handle:
        module_tree = ast.parse(handle.read())
    used = {node.attr for node in ast.walk(module_tree)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "_OP"}
    assert used and used <= set(real), sorted(used - set(real))


def test_import_call_target_operations_exist_with_the_fake_values():
    # An imported routine's call target is HLIL_IMPORT (or HLIL_EXTERN_PTR); the adapter resolves both.
    real = _enum_values("enums.py", "HighLevelILOperation")
    for name in ("HLIL_IMPORT", "HLIL_EXTERN_PTR"):
        assert real.get(name) == getattr(fake.HighLevelILOperation, name).value, name


MIN_COPIED_TEXT = 24


def _texts(path):
    with open(path, encoding="utf-8") as handle:
        module_tree = ast.parse(handle.read())
    texts = []
    for node in ast.walk(module_tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = " ".join(node.value.split())
            if len(text) >= MIN_COPIED_TEXT and " " in text:
                texts.append(text)
    return texts


def test_no_text_is_copied_from_the_real_api():
    corpus = []
    for folder, _, names in os.walk(API):
        for name in sorted(names):
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as handle:
                    corpus.append(" ".join(handle.read().split()))
    real = "\n".join(corpus)
    ours = [os.path.join(ROOT, "tests", "fake_binaryninja", "binaryninja", "__init__.py")]
    for folder, _, names in os.walk(os.path.join(ROOT, "double_fetch_userbuffer")):
        ours.extend(os.path.join(folder, name) for name in sorted(names) if name.endswith(".py"))
    copied = [(os.path.relpath(path, ROOT), text) for path in ours for text in _texts(path) if text in real]
    assert not copied, f"text found verbatim in the Binary Ninja API sources: {copied}"
