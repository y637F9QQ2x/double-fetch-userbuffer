from __future__ import annotations

import pytest

from double_fetch_userbuffer.core.carrier import (
    CARRIER_TAXONOMY,
    classify_carrier,
    rank,
)


@pytest.mark.parametrize("tag, name, mutable", [
    ("type3", "type3-input-buffer", True),
    ("Type3InputBuffer", "type3-input-buffer", True),
    ("method_neither", "type3-input-buffer", True),
    ("userbuffer", "irp-user-buffer", True),
    ("alpc", "alpc-view", True),
    ("alpc_view", "alpc-view", True),
    ("mdl", "mdl-mapped", True),
    ("MmMapLockedPagesSpecifyCache", "mdl-mapped", True),
    ("nameinfo", "minifilter-name-info", True),
    ("systembuffer", "system-buffer", False),
    ("private", "private-copy", False),
    ("snapshot", "private-copy", False),
])
def test_known_tags_classify(tag, name, mutable):
    carrier = classify_carrier(tag)
    assert carrier.name == name
    assert carrier.user_mutable is mutable
    assert carrier.description


def test_unknown_tag_is_unknown():
    carrier = classify_carrier("something_else")
    assert carrier.name == "unknown"
    assert carrier.user_mutable is None
    assert "something_else" in carrier.description


def test_empty_tag_is_unknown():
    for value in (None, "", "   "):
        carrier = classify_carrier(value)
        assert carrier.name == "unknown" and carrier.user_mutable is None


def test_normalization_collapses_separators_and_case():
    assert classify_carrier("MDL-MAPPED").name == "mdl-mapped"
    assert classify_carrier("mdl mapped").name == "mdl-mapped"


def test_rank_orders_user_mutable_highest():
    user_mdl = rank("user", classify_carrier("mdl"))
    user_unknown = rank("user", classify_carrier("mystery"))
    user_private = rank("user", classify_carrier("private"))
    kernel = rank("kernel", classify_carrier("mdl"))
    assert user_mdl > user_unknown > user_private > kernel == 0


def test_taxonomy_is_read_only_mapping():
    assert "mdl" in CARRIER_TAXONOMY and CARRIER_TAXONOMY["mdl"] == "mdl-mapped"
    with pytest.raises(TypeError):
        CARRIER_TAXONOMY["x"] = "y"
