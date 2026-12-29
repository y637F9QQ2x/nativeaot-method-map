"""A loaded image as a set of mapped segments, with bounds-checked little-endian reads by address."""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass

from .errors import ParseError

#: Largest image (sum of segment sizes) the core accepts.
MAX_IMAGE_BYTES = 1 << 32
#: Most segments an image may have.
MAX_SEGMENTS = 4096

_U16 = struct.Struct("<H")
_U32 = struct.Struct("<I")
_I32 = struct.Struct("<i")
_U64 = struct.Struct("<Q")


@dataclass(frozen=True)
class Segment:
    """Bytes mapped at ``start``; ``executable`` marks code segments."""

    start: int
    data: bytes
    executable: bool = False

    @property
    def end(self) -> int:
        return self.start + len(self.data)


class Image:
    """Read-only view of an image's mapped segments.

    Segments must not overlap; every read must fall entirely inside one segment, otherwise
    :class:`ParseError` is raised.
    """

    def __init__(self, segments, pointer_size: int, image_base: int) -> None:
        if pointer_size not in (4, 8):
            raise ParseError(f"unsupported pointer size {pointer_size}")
        if not isinstance(image_base, int) or image_base < 0:
            raise ParseError("invalid image base")
        ordered = sorted((s for s in segments if len(s.data)), key=lambda s: s.start)
        if len(ordered) > MAX_SEGMENTS:
            raise ParseError(f"too many segments ({len(ordered)})")
        total = 0
        previous_end = -1
        for segment in ordered:
            if segment.start < 0:
                raise ParseError("segment with a negative start address")
            if segment.start < previous_end:
                raise ParseError(f"overlapping segments at {segment.start:#x}")
            previous_end = segment.end
            total += len(segment.data)
        if total > MAX_IMAGE_BYTES:
            raise ParseError(f"image too large ({total} bytes)")
        self.segments: tuple[Segment, ...] = tuple(ordered)
        self._starts = [segment.start for segment in self.segments]
        self.pointer_size = pointer_size
        self.image_base = image_base

    def segment_at(self, address: int) -> Segment | None:
        index = bisect.bisect_right(self._starts, address) - 1
        if index < 0:
            return None
        segment = self.segments[index]
        return segment if address < segment.end else None

    def contains(self, address: int, length: int = 1) -> bool:
        segment = self.segment_at(address)
        return segment is not None and length >= 0 and address + length <= segment.end

    def is_executable(self, address: int) -> bool:
        segment = self.segment_at(address)
        return segment is not None and segment.executable

    def view(self, address: int, length: int) -> memoryview:
        """``length`` bytes at ``address`` (zero-copy)."""
        if length < 0:
            raise ParseError("negative read length")
        segment = self.segment_at(address)
        if segment is None and length == 0 and address > 0:
            # An empty range may end a segment (an empty section placed after the last byte).
            before = self.segment_at(address - 1)
            segment = before if before is not None and before.end == address else None
        if segment is None or address + length > segment.end:
            raise ParseError(f"read of {length} bytes at {address:#x} is outside the mapped image")
        offset = address - segment.start
        return memoryview(segment.data)[offset:offset + length]

    def read(self, address: int, length: int) -> bytes:
        return bytes(self.view(address, length))

    def u8(self, address: int) -> int:
        return self.view(address, 1)[0]

    def u16(self, address: int) -> int:
        return _U16.unpack(self.view(address, 2))[0]

    def u32(self, address: int) -> int:
        return _U32.unpack(self.view(address, 4))[0]

    def i32(self, address: int) -> int:
        return _I32.unpack(self.view(address, 4))[0]

    def pointer(self, address: int) -> int:
        if self.pointer_size == 8:
            return _U64.unpack(self.view(address, 8))[0]
        return _U32.unpack(self.view(address, 4))[0]
