"""The segment image model and its bounds-checked reads."""

from __future__ import annotations

import struct

import pytest

from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.image import MAX_SEGMENTS, Image, Segment


def _image(pointer_size=8):
    return Image([Segment(0x2000, struct.pack("<IQ", 0xAABBCCDD, 0x1122334455667788) + b"\x01\x02", False),
                  Segment(0x1000, b"\xc3" * 16, True), Segment(0x3000, b"", False)], pointer_size, 0x1000)


def test_segments_are_sorted_and_empty_ones_dropped():
    image = _image()
    assert [segment.start for segment in image.segments] == [0x1000, 0x2000]
    assert image.segments[0].end == 0x1010
    assert image.pointer_size == 8 and image.image_base == 0x1000


def test_lookups():
    image = _image()
    assert image.segment_at(0xFFF) is None
    assert image.segment_at(0x1010) is None
    assert image.segment_at(0x100F).start == 0x1000
    assert image.contains(0x2000, 14) and not image.contains(0x2000, 15) and not image.contains(0x2000, -1)
    assert not image.contains(0x5000)
    assert image.is_executable(0x1004) and not image.is_executable(0x2000) and not image.is_executable(0x9000)


def test_reads():
    image = _image()
    assert image.u32(0x2000) == 0xAABBCCDD
    assert image.pointer(0x2004) == 0x1122334455667788
    assert image.u16(0x200C) == 0x0201 and image.u8(0x200D) == 2
    assert image.i32(0x2000) == struct.unpack("<i", struct.pack("<I", 0xAABBCCDD))[0]
    assert image.read(0x1000, 2) == b"\xc3\xc3"
    assert bytes(image.view(0x2000, 0)) == b""
    assert _image(4).pointer(0x2004) == 0x55667788


@pytest.mark.parametrize("address,length", [(0x200D, 2), (0x0, 1), (0x1010, 1), (0x100F, 2), (0x2000, -1)])
def test_out_of_range_reads_raise(address, length):
    with pytest.raises(ParseError):
        _image().read(address, length)


def test_constructor_validation():
    with pytest.raises(ParseError):
        Image([], 2, 0)
    with pytest.raises(ParseError):
        Image([], 8, -1)
    with pytest.raises(ParseError):
        Image([Segment(0x10, b"ab"), Segment(0x11, b"cd")], 8, 0)
    with pytest.raises(ParseError):
        Image([Segment(-4, b"ab")], 8, 0)
    with pytest.raises(ParseError):
        Image([Segment(i * 2, b"a") for i in range(MAX_SEGMENTS + 1)], 8, 0)


def test_size_limit(monkeypatch):
    from nativeaot_method_map.core import image as image_module

    monkeypatch.setattr(image_module, "MAX_IMAGE_BYTES", 3)
    with pytest.raises(ParseError):
        Image([Segment(0, b"abcd")], 8, 0)


def test_zero_length_view_at_a_segment_end():
    from nativeaot_method_map.core.errors import ParseError as _ParseError
    from nativeaot_method_map.core.image import Image as _Image, Segment as _Segment

    image = _Image([_Segment(0x1000, b"abcd", False)], 8, 0x1000)
    assert bytes(image.view(0x1004, 0)) == b""
    with pytest.raises(_ParseError):
        image.view(0x1004, 1)
    with pytest.raises(_ParseError):
        image.view(0x1005, 0)
    with pytest.raises(_ParseError):
        image.view(0, 0)
