"""Pure-Python core of the User-Buffer Double-Fetch Finder (standard library only).

The core never imports Binary Ninja and never reads a byte of a binary.  It
works entirely over the structured analysis facts a caller supplies for one
function (SSA def/use chains, memory base+offset accesses, guard dominance, sink
classification and base-pointer origin), and composes them into the Windows
validate-then-reopen double-fetch shape with a user-buffer carrier taxonomy.

Modules:

``errors``   the exceptions raised on purpose
``model``    validation and the bounded, immutable fact records
``addrid``   same memory base+offset identity over the supplied def/use chains
``carrier``  user-buffer carrier taxonomy and base-pointer origin ranking
``fetches``  the (validate-load, use-load, intervening-guard) double-fetch predicate
``detect``   the public entry (``double_fetch_userbuffer``) over one function record
``report``   Markdown and plain-text rendering of the findings
"""

from __future__ import annotations

from .addrid import AddressModel, build_address_model
from .carrier import CARRIER_TAXONOMY, Carrier, classify_carrier, rank
from .detect import analyze_function, analyze_functions, double_fetch_userbuffer
from .errors import DoubleFetchError, ParseError
from .fetches import Finding, FindResult, find_double_fetches
from .model import FunctionFacts, Guard, Limits, MemAccess, Sink, parse_function
from .report import markdown_report, text_report

__all__ = [
    "AddressModel",
    "CARRIER_TAXONOMY",
    "Carrier",
    "DoubleFetchError",
    "Finding",
    "FindResult",
    "FunctionFacts",
    "Guard",
    "Limits",
    "MemAccess",
    "ParseError",
    "Sink",
    "analyze_function",
    "analyze_functions",
    "build_address_model",
    "classify_carrier",
    "double_fetch_userbuffer",
    "find_double_fetches",
    "markdown_report",
    "parse_function",
    "rank",
    "text_report",
]
