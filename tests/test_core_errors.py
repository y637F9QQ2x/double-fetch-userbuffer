from __future__ import annotations

import pytest

from double_fetch_userbuffer.core.errors import DoubleFetchError, ParseError


def test_parse_error_is_a_value_error_and_double_fetch_error():
    error = ParseError("bad input")
    assert isinstance(error, ValueError)
    assert isinstance(error, DoubleFetchError)
    assert error.reason == "bad input"
    assert error.where is None
    assert str(error) == "bad input"


def test_parse_error_prefixes_the_where():
    error = ParseError("must be an integer", "mem_accesses[0].offset")
    assert error.where == "mem_accesses[0].offset"
    assert error.reason == "must be an integer"
    assert str(error) == "mem_accesses[0].offset: must be an integer"


def test_parse_error_can_be_raised_and_caught_as_value_error():
    with pytest.raises(ValueError):
        raise ParseError("x")
