"""Work accounting shared by the metadata reader and the name formatter.

Every decoding and formatting step charges a :class:`WorkMeter`. The meter polls the caller's
cancellation callback by elapsed work (not by entry count), caps the work any single method entry may
use, and caps the work of one whole analysis relative to the size of its input, so crafted metadata
cannot run for hours or grow memory without bound. :class:`BoundedCache` keeps decoded records and
formatted names so that real images, whose entries share types and namespaces, decode each record once.
"""

from __future__ import annotations

from typing import Callable, Hashable

from .errors import ParseError

#: Work units between two polls of the cancellation callback.
POLL_UNITS = 1 << 15
#: Most work units one method entry may use (decoding plus formatting); more makes it undecodable.
MAX_ENTRY_UNITS = 1 << 20
#: Work allowed per input byte for one analysis, on top of :data:`BASE_UNITS`. Ordinary metadata
#: needs well under one unit per byte (each record is decoded once and names are cached); crafted
#: metadata that repeats expensive names reaches this limit, so it sets the worst case.
UNITS_PER_BYTE = 8
#: Work allowed for one analysis regardless of the input size (small images with many map entries).
BASE_UNITS = 1 << 21
#: Largest total weight (record items or string characters) one cache holds before it starts over.
MAX_CACHE_WEIGHT = 1 << 21
#: Most entries read from one map section (327, 306 or 301). Each parsed entry is a few Python objects
#: (about 450 bytes in all), so the parsed map stays under 0.5 GB, and this bounds the number of symbols
#: one apply defines; real images hold far fewer methods. A map past it is read up to the cap and a
#: warning says so. The names made from the entries are bounded separately by :data:`MAX_NAME_TOTAL_CHARS`.
MAX_MAP_ENTRIES = 1_000_000
#: Most characters of method names (symbol plus signature of every named entry) one analysis keeps.
#: Each name is at most 2048 characters, so without this cap crafted metadata with long cached names
#: could make about 4 KB of strings per map entry (4 GB at the entry cap) and as many large comments in
#: Binary Ninja. Real images use about 100 to 300 characters per method, so this covers several hundred
#: thousand methods. Past it naming stops, the named entries are kept and a warning counts the rest.
MAX_NAME_TOTAL_CHARS = 1 << 27
#: Most other names kept for one address shared by several methods (folded code); more are only counted.
MAX_ALIASES = 64


def entry_cap_reached(count: int) -> bool:
    """Whether ``count`` entries already read from one map section reach :data:`MAX_MAP_ENTRIES`."""
    return count >= MAX_MAP_ENTRIES


class WorkLimitError(ParseError):
    """The analysis as a whole used up its work allowance; naming stops here."""


class NameLimitError(WorkLimitError):
    """The names made so far reached :data:`MAX_NAME_TOTAL_CHARS`; naming stops here."""


class NameBudget:
    """Counts the characters of the names one analysis keeps against :data:`MAX_NAME_TOTAL_CHARS`."""

    __slots__ = ("used", "limit")

    def __init__(self, limit: int | None = None) -> None:
        self.used = 0
        self.limit = MAX_NAME_TOTAL_CHARS if limit is None else limit

    def take(self, characters: int) -> None:
        """Account for ``characters`` more; raises :class:`NameLimitError` (nothing taken) past the limit."""
        if self.used + characters > self.limit:
            raise NameLimitError(f"the method names already use {self.used} characters and the next one would pass "
                                 f"the limit of {self.limit} characters for one analysis")
        self.used += characters


class EntryLimitError(ParseError):
    """One method entry needed more work than :data:`MAX_ENTRY_UNITS`; only that entry is skipped."""


def _no_check(_message: str) -> None:
    return None


class WorkMeter:
    """Counts work units, polls ``check`` every :data:`POLL_UNITS` units and enforces the limits."""

    __slots__ = ("check", "status", "used", "limit", "_next_poll", "_entry_limit")

    def __init__(self, check: Callable[[str], None] | None = None, limit: int | None = None) -> None:
        self.check = check or _no_check
        self.status = "decoding metadata"
        self.used = 0
        self.limit = limit
        self._next_poll = POLL_UNITS
        self._entry_limit: int | None = None

    @classmethod
    def for_input(cls, size: int, check: Callable[[str], None] | None = None) -> "WorkMeter":
        """A meter whose total allowance scales with ``size`` input bytes."""
        return cls(check, BASE_UNITS + UNITS_PER_BYTE * max(0, size))

    def charge(self, units: int = 1) -> None:
        used = self.used + units
        self.used = used
        if used >= self._next_poll:
            self._next_poll = used + POLL_UNITS
            self.check(self.status)
        if self._entry_limit is not None and used > self._entry_limit:
            self._entry_limit = None
            raise EntryLimitError(f"naming one entry needs more than {MAX_ENTRY_UNITS} work units")
        if self.limit is not None and used > self.limit:
            raise WorkLimitError(f"the analysis used its whole work allowance ({self.limit} units)")

    def begin_entry(self) -> None:
        """Start a new per-entry allowance of :data:`MAX_ENTRY_UNITS` units."""
        self._entry_limit = self.used + MAX_ENTRY_UNITS

    def end_entry(self) -> None:
        self._entry_limit = None


class BoundedCache:
    """A dictionary whose total weight stays at most :data:`MAX_CACHE_WEIGHT`; it starts over when full."""

    __slots__ = ("_data", "_weight", "_limit")

    def __init__(self, limit: int | None = None) -> None:
        self._data: dict = {}
        self._weight = 0
        self._limit = MAX_CACHE_WEIGHT if limit is None else limit

    def __len__(self) -> int:
        return len(self._data)

    def get(self, key: Hashable):
        return self._data.get(key)

    def put(self, key: Hashable, value, weight: int = 1) -> None:
        weight = max(1, weight)
        if weight > self._limit:
            return  # too large to keep; the caller decodes it again (and pays for it) when needed
        if self._weight + weight > self._limit:
            self._data.clear()
            self._weight = 0
        self._data[key] = value
        self._weight += weight


__all__ = ["BoundedCache", "EntryLimitError", "NameBudget", "NameLimitError", "WorkLimitError", "WorkMeter"]
