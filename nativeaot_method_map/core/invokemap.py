"""Sections 306/307 (``InvokeMap`` / ``VirtualInvokeMap``): the reflection invoke tables.

Used when the stack trace map (327) is absent. Each InvokeMap entry (``ReflectionInvokeMapNode.cs``)
is a NativeFormat vertex in a hashtable::

    compressed uint flags
    .NET 10:      compressed uint Method handle offset
    .NET 8 and 9: compressed uint Method handle offset if flags & 0x4 (HasMetadataHandle), else a
                  native layout name-and-signature offset (not decodable from metadata; skipped)
    compressed uint owning type index         (CommonFixupsTable, section 308: the type's MethodTable)
    [flags & 0x20 HasEntrypoint] compressed uint entry point index (CommonFixupsTable)
    ... (invoke stub and generic arguments, not needed here)

CommonFixupsTable entries are 32-bit relative pointers. NativeFormat metadata shares identical
records, so one Method record can belong to several types; the owning MethodTable is resolved to its
type definition through the ``TypeMap`` (section 301, entries ``(MethodTable index, metadata token)``).
The VirtualInvokeMap carries no entry points; only its entry count is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .budget import entry_cap_reached
from .errors import ParseError
from .nativeformat import NativeHashtable, NativeReader
from .rtr import Layout

HAS_METADATA_HANDLE = 0x04
HAS_ENTRYPOINT = 0x20


@dataclass(frozen=True, slots=True)
class InvokeEntry:
    flags: int
    method: int | None
    address: int | None
    owner: int


@dataclass(frozen=True)
class InvokeMap:
    entries: tuple[InvokeEntry, ...]
    without_metadata: int
    without_entrypoint: int
    #: ``True`` when reading stopped at :data:`~.budget.MAX_MAP_ENTRIES` (more entries exist).
    truncated: bool = False


def _fixup(reader: NativeReader, fixups_address: int, index: int) -> int:
    position = index * 4
    return fixups_address + position + reader.i32(position)


def parse_invoke_map(blob, fixups, fixups_address: int, layout: Layout,
                     check: Callable[[str], None] | None = None) -> InvokeMap:
    reader = NativeReader(blob)
    fixup_reader = NativeReader(fixups)
    table = NativeHashtable(reader, 0)
    entries = []
    without_metadata = without_entrypoint = 0
    truncated = False
    for count, offset in enumerate(table.entries(check)):
        if entry_cap_reached(count):
            truncated = True
            break
        if count >= reader.size:
            raise ParseError("invoke map holds more entries than bytes")
        if check is not None and count % 4096 == 0:
            check(f"reading the invoke map ({count} entries)")
        flags, offset = reader.decode_unsigned(offset)
        method: int | None
        value, offset = reader.decode_unsigned(offset)
        if layout.invoke_metadata_flag and not flags & HAS_METADATA_HANDLE:
            method = None
            without_metadata += 1
        else:
            method = value & layout.offset_mask
        owner_index, offset = reader.decode_unsigned(offset)
        owner = _fixup(fixup_reader, fixups_address, owner_index)
        address: int | None = None
        if flags & HAS_ENTRYPOINT:
            index, offset = reader.decode_unsigned(offset)
            address = _fixup(fixup_reader, fixups_address, index)
        else:
            without_entrypoint += 1
        entries.append(InvokeEntry(flags, method, address, owner))
    return InvokeMap(tuple(entries), without_metadata, without_entrypoint, truncated)


def parse_type_map(blob, fixups, fixups_address: int,
                   check: Callable[[str], None] | None = None,
                   warnings: list[str] | None = None) -> dict[int, int]:
    """Section 301: MethodTable address to the raw metadata token of its type definition.

    At most :data:`~.budget.MAX_MAP_ENTRIES` entries are read; past that a warning goes to ``warnings``.
    """
    reader = NativeReader(blob)
    fixup_reader = NativeReader(fixups)
    result: dict[int, int] = {}
    for count, offset in enumerate(NativeHashtable(reader, 0).entries(check)):
        if entry_cap_reached(count):
            if warnings is not None:
                warnings.append(f"the type map (301) holds more than {count} entries; only the first {count} "
                                "were read, so some invoke map owners may stay ambiguous")
            break
        if check is not None and count % 4096 == 0:
            check(f"reading the type map ({count} entries)")
        index, offset = reader.decode_unsigned(offset)
        token, _ = reader.decode_unsigned(offset)
        result.setdefault(_fixup(fixup_reader, fixups_address, index), token)
    return result


def count_hashtable_entries(blob, check: Callable[[str], None] | None = None,
                            warnings: list[str] | None = None) -> int:
    """Number of entries in a NativeFormat hashtable section (used for the VirtualInvokeMap).

    Counting stops at :data:`~.budget.MAX_MAP_ENTRIES`; the count is then a lower bound and a warning
    saying "at least" goes to ``warnings``.
    """
    reader = NativeReader(blob)
    count = 0
    for _ in NativeHashtable(reader, 0).entries(check):
        if entry_cap_reached(count):
            if warnings is not None:
                warnings.append(f"the virtual invoke map (307) holds at least {count + 1} entries; counting stopped "
                                f"at {count} (entry limit), so its entry count is a lower bound")
            break
        count += 1
    return count
