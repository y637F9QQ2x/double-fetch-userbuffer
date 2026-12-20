"""Exceptions the core raises on purpose."""

from __future__ import annotations

from typing import Optional

__all__ = ("DoubleFetchError", "ParseError")


class DoubleFetchError(Exception):
    """Base class of every error this core raises on purpose."""


class ParseError(DoubleFetchError, ValueError):
    """Malformed analysis input.

    ``where`` names the part of the supplied function record that was wrong when
    it is known; ``reason`` is the message without that prefix.
    """

    def __init__(self, message: str, where: Optional[str] = None) -> None:
        super().__init__(message if where is None else f"{where}: {message}")
        self.reason = message
        self.where = where
