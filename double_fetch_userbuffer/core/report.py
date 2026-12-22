"""Render the double-fetch findings as Markdown and plain text.

The report lists each (validate-load, use-load, guard) triple with its carrier,
base-pointer origin and sink kind, puts the user-mapped carriers first, and
prints every cap as "at least N" so nothing is silently dropped.
"""

from __future__ import annotations

from typing import List

from .fetches import Finding, FindResult

__all__ = ["markdown_report", "text_report"]

def _rank_label(value: int) -> str:
    if value >= 3:
        return "user buffer, user-mutable carrier"
    if value == 2:
        return "user buffer, carrier unclassified"
    if value == 1:
        return "user buffer, private-copy carrier (likely safe)"
    return "non-user base (likely safe)"


def _plain(text: str) -> str:
    """``text`` with every control or other non-printable character (newlines included) made a space."""
    return "".join(char if char.isprintable() else " " for char in text)


def _node(value: object) -> str:
    """A caller-supplied node, base or kind token on one line (no embedded newline can forge a line)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return f"{value:#x}"
    return _plain(str(value))


def _cell(value: object) -> str:
    """A token safe inside a Markdown table cell and a backtick span (no ``|``, backtick or newline)."""
    return _node(value).replace("`", "'").replace("|", "\\|")


def _offset(value: int) -> str:
    """A signed hex offset (``+0x10`` or ``-0x10``) so a negative offset renders cleanly."""
    if value < 0:
        return f"-{-value:#x}"
    return f"+{value:#x}"


def _title(result: FindResult, function_name: str) -> str:
    name = function_name or "function"
    return f"User-buffer double fetches in {name}"


def _finding_line(index: int, finding: Finding) -> str:
    carrier = finding.carrier
    carrier_text = carrier.name if carrier.name != "unknown" else "unknown carrier"
    return (f"{index}. base {_node(finding.base)}{_offset(finding.offset)}: "
            f"validate load {_node(finding.validate_node)}, re-read {_node(finding.use_node)} "
            f"feeds {_node(finding.sink_kind)} sink {_node(finding.sink_node)}; "
            f"guard on {_node(finding.guard_on_node)}; origin {finding.origin}; carrier {carrier_text}")


def text_report(result: FindResult, function_name: str = "") -> str:
    """A plain-text report of ``result`` (one block, newline separated)."""
    lines: List[str] = [_title(result, function_name)]
    if not result.findings:
        lines.append("No validate-then-reopen double fetch found.")
    else:
        lines.append(f"{len(result.findings)} double-fetch triple(s), most suspicious first:")
        for index, finding in enumerate(result.findings, 1):
            lines.append(_finding_line(index, finding))
            lines.append(f"   rank: {_rank_label(finding.rank)}; "
                         f"carrier detail: {finding.carrier.description}")
    lines.append(f"Address classes read two or more times: {result.address_classes}")
    for note in result.notes or []:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def markdown_report(result: FindResult, function_name: str = "") -> str:
    """A Markdown report of ``result`` for Binary Ninja's report view."""
    out: List[str] = [f"# {_title(result, function_name)}", ""]
    if not result.findings:
        out.append("No validate-then-reopen double fetch was found for the supplied facts.")
        out.append("")
        out.append(f"Address classes read two or more times: **{result.address_classes}**")
        for note in result.notes or []:
            out.append(f"- note: {note}")
        return "\n".join(out)

    out.append(f"**{len(result.findings)}** double-fetch triple(s), most suspicious first.")
    out.append("")
    out.append("| # | base + offset | validate | re-read | sink | guard | origin | carrier | rank |")
    out.append("| - | ------------- | -------- | ------- | ---- | ----- | ------ | ------- | ---- |")
    for index, finding in enumerate(result.findings, 1):
        carrier = finding.carrier.name if finding.carrier.name != "unknown" else "unknown"
        out.append(
            f"| {index} | `{_cell(finding.base)}`{_offset(finding.offset)} | `{_cell(finding.validate_node)}` | "
            f"`{_cell(finding.use_node)}` | {_cell(finding.sink_kind)} `{_cell(finding.sink_node)}` | "
            f"`{_cell(finding.guard_on_node)}` | {finding.origin} | {carrier} | "
            f"{_rank_label(finding.rank)} |"
        )
    out.append("")
    out.append("## Carrier detail")
    out.append("")
    for index, finding in enumerate(result.findings, 1):
        out.append(f"{index}. {finding.carrier.description}")
    out.append("")
    out.append(f"Address classes read two or more times: **{result.address_classes}**")
    if result.notes:
        out.append("")
        out.append("## Notes")
        for note in result.notes:
            out.append(f"- {note}")
    return "\n".join(out)
