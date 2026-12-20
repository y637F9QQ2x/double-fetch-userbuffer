"""plugin.json and the repository files must satisfy the Binary Ninja extension rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from double_fetch_userbuffer import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int, "name": str, "type": list, "api": list, "description": str,
    "longdescription": str, "license": dict, "platforms": list, "installinstructions": dict,
    "dependencies": dict, "version": str, "author": str, "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]
INSTALL = "Install via the Extension Manager (Plugins > Manage Extensions)."


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def _read_bytes(name: str) -> bytes:
    with open(os.path.join(ROOT, name), "rb") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), key
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version_api_and_type(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= ALLOWED_TYPES


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.0" == __version__


def test_name(manifest):
    name = manifest["name"]
    assert name == "User-Buffer Double-Fetch Finder"
    assert 0 < len(name) <= 64 and name.strip() == name
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name.lower(), f"the name must not contain {word!r}"


def test_descriptions(manifest):
    description = manifest["description"]
    assert 0 < len(description) <= 80 and "\n" not in description
    long = manifest["longdescription"]
    assert len(long) >= 100 and "\n## Features\n" in long and "\n## Usage\n" in long
    from double_fetch_userbuffer import plugin
    for _, name, *_ in plugin.COMMANDS:
        assert name.split("\\", 1)[1] in long, name
    for key, _ in plugin.SETTINGS:
        assert key in long, key
    for target in re.findall(r"\]\(([^)]+)\)", long):
        assert target.startswith("https://"), target


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(text == INSTALL for text in instructions.values())


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_license_matches_the_license_file(manifest):
    assert set(manifest["license"]) == {"name", "text"}
    assert manifest["license"]["name"] == "MIT"
    on_disk = _read("LICENSE")
    assert "\r" not in on_disk, "LICENSE must use LF line endings"
    assert manifest["license"]["text"] == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert on_disk.rstrip().endswith("OTHER DEALINGS IN THE\nSOFTWARE.")


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n") and "\r" not in raw
    json.loads(raw)


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", ".gitattributes",
                 "pyproject.toml", ".github/workflows/ci.yml", ".github/workflows/release.yml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py"):
        assert os.path.isfile(os.path.join(ROOT, "double_fetch_userbuffer", name)), name


def test_line_endings_are_normalized_by_git():
    assert _read(".gitattributes").split() == ["*", "text=auto", "eol=lf"]
    assert _read_bytes(".gitattributes") == b"* text=auto eol=lf\n"


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_tool_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text
    assert 'include = ["double_fetch_userbuffer/core/*"]' in text and "fail_under = 90" in text and "branch = true" in text


def test_workflows():
    ci = _read(".github/workflows/ci.yml")
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "macos" not in ci.lower() and "include:" not in ci
    release = _read(".github/workflows/release.yml")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release


def test_readme_documents_commands_and_settings():
    readme = _read("README.md")
    from double_fetch_userbuffer import plugin
    assert readme.startswith("# User-Buffer Double-Fetch Finder\n")
    for _, name, *_ in plugin.COMMANDS:
        assert name.split("\\", 1)[1] in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{plugin.SETTINGS_GROUP}.{key}`" in readme and properties["title"] in readme, key
    assert "CVE-2025-55680" in readme


def test_readme_credits_prior_art():
    readme = _read("README.md")
    assert "\n## Prior art\n" in readme
    section = " ".join(readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0].split())
    for needle in ("Bochspwn", "Project Zero", "Mateusz Jurczyk", "Gynvael Coldwind", "Apache-2.0",
                   "Driver Triage", "Dataflow Labels", "VulnFanatic", "Martyx00",
                   "No code from these projects is used; this implementation follows the public",
                   "not affiliated with or endorsed by"):
        assert needle in section, needle
    assert re.search(r"\b(the )?(first|only) (plugin|tool|extension)\b", readme, re.IGNORECASE) is None


def test_readme_names_the_third_party_notices():
    readme = _read("README.md")
    section = " ".join(readme.split("\n## License\n", 1)[1].split())
    for needle in (".github/workflows/release.yml", "Vector35/sample_plugin", ".github/PROVENANCE.md",
                   "tests/fake_binaryninja/", "Vector35/binaryninja-api", "tests/fake_binaryninja/PROVENANCE.md"):
        assert needle in section, needle
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    workflow = " ".join(_read(".github/PROVENANCE.md").split())
    assert "https://github.com/Vector35/sample_plugin" in workflow and "copied\nunmodified".replace("\n", " ") in workflow
    stand_in = " ".join(_read("tests/fake_binaryninja/PROVENANCE.md").split())
    assert "https://github.com/Vector35/binaryninja-api" in stand_in
    assert "Copyright (c) 2015-2026 Vector 35 Inc" in stand_in
    for notice in (workflow, stand_in):
        assert "Permission is hereby granted, free of charge" in notice
        assert "not affiliated with or endorsed by Vector 35" in notice
