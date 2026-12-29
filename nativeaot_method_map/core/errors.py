"""The one exception type every core parser raises for malformed or unsupported input."""

from __future__ import annotations


class ParseError(Exception):
    """Malformed, truncated or out-of-range NativeAOT data.

    Parsers raise only this type (never ``IndexError``, ``struct.error``, ``RecursionError`` or
    ``MemoryError``), so callers can treat any input as untrusted.
    """
