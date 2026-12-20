"""Load the plugin exactly as Binary Ninja does: the repository folder imported as a package."""

from __future__ import annotations

import importlib.util
import os
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE_DIR = "double_fetch_userbuffer"
EXPECTED_COMMANDS = {
    "User-Buffer Double-Fetch Finder\\Find Double Fetches in This Function": "function",
    "User-Buffer Double-Fetch Finder\\Scan All Functions for Double Fetches": "view",
}


def _load_entry(name=None):
    name = name or "bnplugin_" + uuid.uuid4().hex[:12]
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, "__init__.py"),
                                                  submodule_search_locations=[ROOT])
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return name


def _plain_package_modules():
    return {m for m in sys.modules if m == PACKAGE_DIR or m.startswith(PACKAGE_DIR + ".")}


@pytest.fixture
def unload():
    names = []
    yield names
    for name in names:
        for module_name in [m for m in sys.modules if m == name or m.startswith(name + ".")]:
            del sys.modules[module_name]


def test_entry_point_registers_under_a_random_package_name(unload):
    before = _plain_package_modules()
    name = _load_entry()
    unload.append(name)
    plugin = sys.modules[f"{name}.{PACKAGE_DIR}.plugin"]
    assert f"{name}.{PACKAGE_DIR}.bn_adapter" in sys.modules
    assert sys.modules[f"{name}.{PACKAGE_DIR}.bn_adapter"] is plugin.adapter
    assert f"{name}.{PACKAGE_DIR}.core.detect" in sys.modules
    assert _plain_package_modules() == before  # no second copy under the plain name

    registered = {command.name: command.kind for command in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert [command.name for command in bn.PluginCommand.registered] == [entry[1] for entry in plugin.COMMANDS]
    assert all(command.description for command in bn.PluginCommand.registered)
    assert all(callable(command.action) and callable(command.is_valid) for command in bn.PluginCommand.registered)
    assert bn.Settings.groups == {"double_fetch_userbuffer": "User-Buffer Double-Fetch Finder"}
    assert set(bn.Settings.schema) == {"double_fetch_userbuffer.userBuffersOnly",
                                       "double_fetch_userbuffer.maxFunctions"}
    assert bn.Settings.rejected == []

    assert plugin.register() is False  # a second call is a no-op
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)


def test_every_registered_command_has_a_working_validity_check(unload):
    unload.append(_load_entry())
    bv = bn.BinaryView(b"\x00" * 16)
    func = bv.add_function(0, "f")
    for command in bn.PluginCommand.registered:
        if command.kind == "function":
            assert command.is_valid(bv, func) is True
            assert command.is_valid(bv, None) is False and command.is_valid(None, func) is False
        else:
            assert command.is_valid(bv) is True and command.is_valid(None) is False


def test_entry_point_is_silent_without_binary_ninja(unload, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)  # "import binaryninja" now raises ImportError
    name = _load_entry()
    unload.append(name)
    assert bn.PluginCommand.registered == []
    assert f"{name}.{PACKAGE_DIR}.plugin" not in sys.modules


def test_import_errors_inside_the_plugin_are_not_hidden(unload, monkeypatch):
    name = "bnplugin_" + uuid.uuid4().hex[:12]
    unload.append(name)
    monkeypatch.setitem(sys.modules, f"{name}.{PACKAGE_DIR}.core.report", None)
    with pytest.raises(ImportError, match="core.report"):
        _load_entry(name)
    assert bn.PluginCommand.registered == []


def test_entry_point_imported_as_a_plain_module_is_silent():
    spec = importlib.util.spec_from_file_location("__init__", os.path.join(ROOT, "__init__.py"))
    module = importlib.util.module_from_spec(spec)
    assert not module.__package__
    spec.loader.exec_module(module)
    assert bn.PluginCommand.registered == []
