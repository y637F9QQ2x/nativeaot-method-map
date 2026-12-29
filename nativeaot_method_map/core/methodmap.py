"""Section 327 (``BlobIdStackTraceMethodRvaToTokenMapping``): method entry points to metadata handles.

Format (dotnet/runtime ``StackTraceMethodMappingNode.cs``, read by ``StackTraceMetadata.cs``), the same
for .NET 8, 9 and 10::

    int32 count
    repeated: uint8 command
              [command & 0x01] uint32 owning type token        (a full handle token)
              [command & 0x02] compressed uint name             (ConstantStringValue offset)
              [command & 0x04] compressed uint signature        (MethodSignature offset; clears the generic args)
              [command & 0x08] compressed uint signature, compressed uint generic args (ConstantStringArray)
              int32 relative pointer to the method entry point  (target = field address + value)
    command & 0x10 marks a method hidden from stack traces (.NET 9 and later).

Owning type, name and signature persist from entry to entry until a command updates them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .budget import entry_cap_reached
from .errors import ParseError
from .metadata import NIL, Handle, MetadataReader
from .nativeformat import NativeReader

UPDATE_OWNING_TYPE = 0x01
UPDATE_NAME = 0x02
UPDATE_SIGNATURE = 0x04
UPDATE_GENERIC_SIGNATURE = 0x08
IS_HIDDEN = 0x10
KNOWN_COMMAND_BITS = 0x1F
#: Smallest entry: the command byte and the relative pointer.
MIN_ENTRY_BYTES = 5


@dataclass(frozen=True, slots=True)
class StackTraceEntry:
    """One mapping entry: the method's entry point and the metadata that names it."""

    address: int
    owning_type: Handle
    name: int
    signature: int
    generic_arguments: int
    hidden: bool


@dataclass(frozen=True)
class MethodMap:
    entries: tuple[StackTraceEntry, ...]
    declared_count: int
    #: ``True`` when reading stopped at :data:`~.budget.MAX_MAP_ENTRIES`; ``declared_count`` entries exist.
    truncated: bool = False


def parse_method_map(blob, blob_address: int, metadata: MetadataReader,
                     check: Callable[[str], None] | None = None) -> MethodMap:
    """Decode the whole section; ``blob_address`` is where the section starts in the image.

    An empty section (zero bytes) is an empty map, like a count of 0. At most
    :data:`~.budget.MAX_MAP_ENTRIES` entries are read; past that ``truncated`` is set.
    """
    reader = NativeReader(blob)
    if reader.size == 0:
        return MethodMap((), 0)
    if reader.size < 4:
        raise ParseError("stack trace method map is shorter than its count field")
    declared = reader.i32(0)
    if declared < 0 or declared > (reader.size - 4) // MIN_ENTRY_BYTES:
        raise ParseError(f"stack trace method map declares an implausible count ({declared})")
    entries = []
    owning_type = NIL
    name = signature = generic_arguments = 0
    position = 4
    while position < reader.size:
        if len(entries) >= declared:
            raise ParseError("stack trace method map holds more entries than it declares")
        if entry_cap_reached(len(entries)):
            return MethodMap(tuple(entries), declared, True)
        if check is not None and len(entries) % 4096 == 0:
            check(f"reading the method map ({len(entries)} of {declared})")
        command = reader.u8(position)
        position += 1
        if command & ~KNOWN_COMMAND_BITS:
            # The entry layout depends on the command bits, so the rest of the map cannot be read either.
            raise ParseError(f"unknown stack trace command {command:#x} at offset {position - 1:#x} (a newer "
                             "runtime may have extended the format; the whole map is rejected)")
        if command & UPDATE_OWNING_TYPE:
            owning_type = metadata.handle_from_token(reader.u32(position))
            position += 4
        if command & UPDATE_NAME:
            name, position = reader.decode_unsigned(position)
            name &= metadata.layout.offset_mask
        if command & UPDATE_SIGNATURE:
            signature, position = reader.decode_unsigned(position)
            signature &= metadata.layout.offset_mask
            generic_arguments = 0
        if command & UPDATE_GENERIC_SIGNATURE:
            signature, position = reader.decode_unsigned(position)
            signature &= metadata.layout.offset_mask
            generic_arguments, position = reader.decode_unsigned(position)
            generic_arguments &= metadata.layout.offset_mask
        delta = reader.i32(position)
        address = blob_address + position + delta
        position += 4
        entries.append(StackTraceEntry(address, owning_type, name, signature, generic_arguments,
                                       bool(command & IS_HIDDEN)))
    if len(entries) != declared:
        raise ParseError(f"stack trace method map declares {declared} entries but holds {len(entries)}")
    return MethodMap(tuple(entries), declared)
