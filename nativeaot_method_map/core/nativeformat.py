"""NativeFormat primitives: the compressed integers, strings and hashtables NativeAOT images use.

The encodings follow the public dotnet/runtime sources (``NativeFormatReader.Primitives.cs``,
``NativeFormatReader.String.cs`` and ``NativeFormatReader.cs``). Every read is bounds checked and
raises :class:`ParseError` on malformed data.
"""

from __future__ import annotations

import struct
from typing import Callable, Iterator

from .errors import ParseError

#: Longest string the decoder accepts (bytes).
MAX_STRING_BYTES = 1 << 20
#: Hashtable buckets walked between two polls of the cancellation callback (empty buckets included).
POLL_BUCKETS = 1 << 16

_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_I32 = struct.Struct("<i")


class NativeReader:
    """Bounds-checked reader over one NativeFormat blob; offsets are relative to the blob start."""

    __slots__ = ("_data", "size")

    def __init__(self, data) -> None:
        self._data = memoryview(data).cast("B") if not isinstance(data, memoryview) else data.cast("B")
        self.size = len(self._data)

    def _need(self, offset: int, length: int) -> None:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise ParseError(f"read of {length} bytes at blob offset {offset:#x} is out of range ({self.size:#x})")

    def u8(self, offset: int) -> int:
        self._need(offset, 1)
        return self._data[offset]

    def u16(self, offset: int) -> int:
        self._need(offset, 2)
        return _U16.unpack_from(self._data, offset)[0]

    def u32(self, offset: int) -> int:
        self._need(offset, 4)
        return _U32.unpack_from(self._data, offset)[0]

    def i32(self, offset: int) -> int:
        self._need(offset, 4)
        return _I32.unpack_from(self._data, offset)[0]

    def bytes_at(self, offset: int, length: int) -> bytes:
        self._need(offset, length)
        return bytes(self._data[offset:offset + length])

    def decode_unsigned(self, offset: int) -> tuple[int, int]:
        """A compressed unsigned 32-bit integer: ``(value, next offset)``."""
        val = self.u8(offset)
        if not val & 1:
            return val >> 1, offset + 1
        if not val & 2:
            return (val >> 2) | (self.u8(offset + 1) << 6), offset + 2
        if not val & 4:
            self._need(offset, 3)
            data = self._data
            return (val >> 3) | (data[offset + 1] << 5) | (data[offset + 2] << 13), offset + 3
        if not val & 8:
            self._need(offset, 4)
            data = self._data
            return ((val >> 4) | (data[offset + 1] << 4) | (data[offset + 2] << 12)
                    | (data[offset + 3] << 20)), offset + 4
        if not val & 16:
            return self.u32(offset + 1), offset + 5
        raise ParseError(f"invalid compressed integer at blob offset {offset:#x}")

    def decode_signed(self, offset: int) -> tuple[int, int]:
        """A compressed signed 32-bit integer: ``(value, next offset)``."""
        val = self.u8(offset)
        if not val & 1:
            return _sbyte(val) >> 1, offset + 1
        if not val & 2:
            return (val >> 2) | (_sbyte(self.u8(offset + 1)) << 6), offset + 2
        if not val & 4:
            self._need(offset, 3)
            data = self._data
            return (val >> 3) | (data[offset + 1] << 5) | (_sbyte(data[offset + 2]) << 13), offset + 3
        if not val & 8:
            self._need(offset, 4)
            data = self._data
            return ((val >> 4) | (data[offset + 1] << 4) | (data[offset + 2] << 12)
                    | (_sbyte(data[offset + 3]) << 20)), offset + 4
        if not val & 16:
            return self.i32(offset + 1), offset + 5
        raise ParseError(f"invalid compressed integer at blob offset {offset:#x}")

    def skip_integer(self, offset: int) -> int:
        return self.decode_unsigned(offset)[1]

    def decode_string(self, offset: int) -> tuple[str, int]:
        """A length-prefixed UTF-8 string: ``(text, next offset)``; invalid UTF-8 is replaced."""
        length, offset = self.decode_unsigned(offset)
        if length > MAX_STRING_BYTES:
            raise ParseError(f"string of {length} bytes at blob offset {offset:#x} exceeds the limit")
        self._need(offset, length)
        return bytes(self._data[offset:offset + length]).decode("utf-8", "replace"), offset + length

    def relative_offset(self, offset: int) -> tuple[int, int]:
        """A signed delta relative to its own position: ``(target offset, next offset)``."""
        delta, following = self.decode_signed(offset)
        target = offset + delta
        if not 0 <= target < self.size:
            raise ParseError(f"relative offset at {offset:#x} points outside the blob")
        return target, following


def _sbyte(value: int) -> int:
    return value - 256 if value & 0x80 else value


class NativeHashtable:
    """A NativeFormat hashtable (``VertexHashtable``) starting at ``offset`` of ``reader``."""

    __slots__ = ("_reader", "_base", "_buckets", "_entry_size")

    def __init__(self, reader: NativeReader, offset: int = 0) -> None:
        header = reader.u8(offset)
        shift = header >> 2
        entry_index_size = header & 3
        if entry_index_size > 2:
            raise ParseError("invalid hashtable entry index size")
        base = offset + 1
        buckets = 1 << shift if shift <= 31 else 0
        entry_size = 1 << entry_index_size
        # The bucket table holds buckets + 1 offsets; it must fit in the blob.
        if shift > 31 or base + (buckets + 1) * entry_size > reader.size:
            raise ParseError(f"hashtable bucket table ({shift=}) does not fit in the blob")
        self._reader = reader
        self._base = base
        self._buckets = buckets
        self._entry_size = entry_size

    @property
    def bucket_count(self) -> int:
        return self._buckets

    def _bucket_bound(self, index: int) -> int:
        position = self._base + index * self._entry_size
        if self._entry_size == 1:
            return self._reader.u8(position)
        if self._entry_size == 2:
            return self._reader.u16(position)
        return self._reader.u32(position)

    def entries(self, check: Callable[[str], None] | None = None) -> Iterator[int]:
        """Yield the blob offset of every entry's payload, bucket by bucket.

        ``check`` is polled every :data:`POLL_BUCKETS` buckets, so a table of many empty buckets (which
        yields nothing for the caller to poll on) can still be cancelled.
        """
        reader = self._reader
        for bucket in range(self._buckets):
            if check is not None and bucket % POLL_BUCKETS == 0:
                check(f"reading a hashtable (bucket {bucket} of {self._buckets})")
            start = self._base + self._bucket_bound(bucket)
            end = self._base + self._bucket_bound(bucket + 1)
            if end > reader.size or start > end:
                raise ParseError(f"hashtable bucket {bucket} has an invalid range")
            position = start
            while position < end:
                reader.u8(position)  # low byte of the hash code
                target, position = reader.relative_offset(position + 1)
                yield target
            if position != end:
                raise ParseError(f"hashtable bucket {bucket} overruns its range")
