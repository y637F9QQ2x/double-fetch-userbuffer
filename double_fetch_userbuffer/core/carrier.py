"""User-buffer carrier taxonomy and base-pointer origin ranking.

The dangerous double fetch is the one whose second read still targets memory the
attacker can mutate: a ``METHOD_NEITHER`` / ``Type3InputBuffer`` raw user
pointer, an ALPC or section view mapped into both address spaces, a minifilter
name-information buffer, or an MDL mapping created over probed-and-locked user
pages (the kernel mapping and the user buffer share the same physical pages).  A
value first copied into a private kernel allocation is safe.

This module names a carrier tag, says whether that carrier leaves the bytes
user-mutable, and ranks a ``(origin, carrier)`` pair so the detector can put the
user-mapped carriers first and rank a private kernel copy last.  It makes no IL
decision; it only classifies the facts the caller supplied.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Optional, Tuple

__all__ = [
    "CARRIER_TAXONOMY",
    "Carrier",
    "classify_carrier",
    "rank",
]


@dataclass(frozen=True)
class Carrier:
    """A classified carrier: its canonical name, a human description, and whether it is user-mutable."""

    tag: str
    name: str
    description: str
    #: True if the bytes stay mappable/mutable by user mode, False for a private kernel copy,
    #: None when the carrier is unknown.
    user_mutable: Optional[bool]


#: Canonical carrier name -> (description, user-mutable, the tags that map to it).
_DEFINITIONS: Tuple[Tuple[str, str, Optional[bool], Tuple[str, ...]], ...] = (
    ("type3-input-buffer", "Type3InputBuffer (METHOD_NEITHER user pointer)", True,
     ("type3", "type3inputbuffer", "method_neither", "methodneither", "neither")),
    ("irp-user-buffer", "Irp->UserBuffer raw user pointer", True,
     ("userbuffer", "irpuserbuffer", "irp_user_buffer", "user_buffer")),
    ("alpc-view", "ALPC or section view mapped into both address spaces", True,
     ("alpc", "alpcview", "alpc_view", "sectionview", "section_view", "mappedview", "mapped_view")),
    ("mdl-mapped", "MDL mapping over probed-and-locked user pages (shared physical pages)", True,
     ("mdl", "mdlmapped", "mdl_mapped", "mmmaplockedpages", "mmmaplockedpagesspecifycache", "lockedpages")),
    ("minifilter-name-info", "Minifilter name-information buffer", True,
     ("nameinfo", "name_info", "fltname", "flt_name", "fltfilenameinformation", "nameinformation")),
    ("system-buffer", "METHOD_BUFFERED SystemBuffer (kernel copy)", False,
     ("systembuffer", "system_buffer", "method_buffered", "methodbuffered", "associatedirp")),
    ("private-copy", "Private kernel pool or stack copy", False,
     ("private", "privatecopy", "private_copy", "poolcopy", "pool_copy", "stackcopy", "stack_copy",
      "snapshot", "captured", "capture")),
)

def _build_tag_index() -> dict:
    """Map every tag (canonical name and alias) to ``(canonical name, description, user-mutable)``."""
    index = {}
    for name, description, mutable, tags in _DEFINITIONS:
        for tag in (name, *tags):
            index[tag] = (name, description, mutable)
    return index


#: Tag (canonical or alias) -> (canonical name, description, user-mutable).  Built once, read-only.
_BY_TAG = MappingProxyType(_build_tag_index())


def _build_taxonomy() -> dict:
    return {tag: value[0] for tag, value in _BY_TAG.items()}


#: Read-only view of the carrier taxonomy: tag -> canonical name.
CARRIER_TAXONOMY = MappingProxyType(_build_taxonomy())


def _normalize(tag: Optional[str]) -> str:
    if not tag:
        return ""
    cleaned = []
    for char in tag.strip().lower():
        cleaned.append(char if char.isalnum() else "_")
    return "".join(cleaned).strip("_")


def classify_carrier(tag: Optional[str]) -> Carrier:
    """Classify a carrier tag into the taxonomy (an unknown or empty tag becomes ``unknown``)."""
    normalized = _normalize(tag)
    if not normalized:
        return Carrier("", "unknown", "unknown or unspecified carrier", None)
    collapsed = normalized.replace("_", "")
    entry = _BY_TAG.get(normalized) or _BY_TAG.get(collapsed)
    if entry is None:
        return Carrier(normalized, "unknown", f"unrecognized carrier {normalized!r}", None)
    name, description, mutable = entry
    return Carrier(normalized, name, description, mutable)


#: Rank bands (higher is more suspicious); the detector sorts findings by this.
RANK_USER_MAPPED_CARRIER = 3
RANK_USER_UNKNOWN_CARRIER = 2
RANK_USER_SAFE_CARRIER = 1
RANK_NON_USER = 0


def rank(origin: str, carrier: Carrier) -> int:
    """Rank a ``(origin, carrier)`` pair: a user origin on a user-mutable carrier ranks highest."""
    if origin != "user":
        return RANK_NON_USER
    if carrier.user_mutable is True:
        return RANK_USER_MAPPED_CARRIER
    if carrier.user_mutable is None:
        return RANK_USER_UNKNOWN_CARRIER
    return RANK_USER_SAFE_CARRIER
