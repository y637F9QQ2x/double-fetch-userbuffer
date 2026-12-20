"""Public entry point: validate a supplied function record and detect double fetches.

``double_fetch_userbuffer`` is the orchestrator tool: it takes one function
record (the ``func`` dict described in :mod:`.model`), validates it, builds the
address model and returns the ranked findings.  It is pure composition over the
caller-supplied SSA def/use, memory base+offset facts, guard dominance, sink
classification and base-pointer origin; no byte is ever parsed here.
"""

from __future__ import annotations

from typing import Any, List

from .addrid import build_address_model
from .errors import ParseError
from .fetches import FindResult, find_double_fetches
from .model import LIMITS, Limits, parse_function

__all__ = ["analyze_function", "analyze_functions", "double_fetch_userbuffer"]


def analyze_function(data: Any, limits: Limits = LIMITS) -> FindResult:
    """Validate ``data`` (one function record) and return its ranked double-fetch findings."""
    facts = parse_function(data, limits)
    model = build_address_model(facts)
    return find_double_fetches(facts, model)


#: Alias matching the orchestrator tool name.
double_fetch_userbuffer = analyze_function


def analyze_functions(records: Any, limits: Limits = LIMITS) -> List[FindResult]:
    """Validate and analyze a list of function records, returning one result per record.

    A top-level value that is not a list is a :class:`~.errors.ParseError`; each
    element must be a function record.
    """
    if not isinstance(records, list):
        raise ParseError("expected a list of function records", "records")
    return [analyze_function(record, limits) for record in records]
