"""NativeFormat primitives: compressed integers, strings, relative offsets and hashtables."""

from __future__ import annotations

import struct

import pytest
from naot_builder import enc_signed, enc_unsigned, hashtable

from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.nativeformat import MAX_STRING_BYTES, NativeHashtable, NativeReader


@pytest.mark.parametrize("value", [0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000, 0xFFFFFFF, 0x10000000,
                                   0xFFFFFFFF])
def test_unsigned_round_trip_in_every_width(value):
    data = enc_unsigned(value) + b"\xaa"
    assert NativeReader(data).decode_unsigned(0) == (value, len(data) - 1)


@pytest.mark.parametrize("value", [0, 1, -1, 63, -64, 64, -65, 0x1FFF, -0x2000, 0x2000, 0xFFFFF, -0x100000,
                                   0x100000, 0x7FFFFFF, -0x8000000, 0x8000000, -0x80000000, 0x7FFFFFFF])
def test_signed_round_trip_in_every_width(value):
    data = enc_signed(value)
    assert NativeReader(data).decode_signed(0) == (value, len(data))


def test_known_encodings_from_the_runtime_decoder():
    reader = NativeReader(bytes([0x04, 0x05, 0x02, 0xFE]))
    assert reader.decode_unsigned(0) == (2, 1)  # even first byte: value >> 1
    assert reader.decode_unsigned(1) == ((0x05 >> 2) | (0x02 << 6), 3)
    assert reader.decode_signed(3) == (-1, 4)  # 0xFE as sbyte >> 1


@pytest.mark.parametrize("data", [b"\x1f\x00\x00\x00\x00\x00", b"\xff"])
def test_invalid_integer_prefix(data):
    with pytest.raises(ParseError):
        NativeReader(data).decode_unsigned(0)
    with pytest.raises(ParseError):
        NativeReader(data).decode_signed(0)


@pytest.mark.parametrize("data", [b"\x01", b"\x03\x00", b"\x07\x00\x00", b"\x0f\x00\x00\x00", b""])
def test_truncated_integers(data):
    with pytest.raises(ParseError):
        NativeReader(data).decode_unsigned(0)
    with pytest.raises(ParseError):
        NativeReader(data).decode_signed(0)


def test_fixed_reads_and_bounds():
    reader = NativeReader(struct.pack("<HIi", 0x1234, 0xDEADBEEF, -5))
    assert reader.u16(0) == 0x1234 and reader.u32(2) == 0xDEADBEEF and reader.i32(6) == -5
    assert reader.bytes_at(0, 2) == b"\x34\x12"
    assert reader.skip_integer(0) == 1
    for call in (lambda: reader.u8(10), lambda: reader.u16(9), lambda: reader.u32(-1), lambda: reader.i32(8),
                 lambda: reader.bytes_at(5, 6), lambda: reader.bytes_at(0, -1)):
        with pytest.raises(ParseError):
            call()


def test_memoryview_input_is_accepted():
    data = memoryview(b"\x00\x04\x02")[1:]
    assert NativeReader(data).decode_unsigned(0) == (2, 1)


def test_strings():
    text = "Demo.\u00c4pp"
    data = enc_unsigned(len(text.encode())) + text.encode() + enc_unsigned(0)
    reader = NativeReader(data)
    value, following = reader.decode_string(0)
    assert value == text
    assert reader.decode_string(following) == ("", following + 1)
    assert NativeReader(b"\x04\xff\xfe").decode_string(0)[0] == "\ufffd\ufffd"  # invalid UTF-8 replaced
    with pytest.raises(ParseError):
        NativeReader(b"\x08ab").decode_string(0)  # 4 bytes declared, 2 present
    with pytest.raises(ParseError):
        NativeReader(enc_unsigned(MAX_STRING_BYTES + 1)).decode_string(0)


def test_relative_offsets():
    reader = NativeReader(bytes([0x04, 0x00, 0x00, 0x00, 0xFE]))
    assert reader.relative_offset(0) == (2, 1)
    assert reader.relative_offset(4) == (3, 5)  # 0xFE: -1
    with pytest.raises(ParseError):
        NativeReader(bytes([0xFC])).relative_offset(0)  # -2 from offset 0
    with pytest.raises(ParseError):
        NativeReader(bytes([0x20])).relative_offset(0)  # +16 past the end


@pytest.mark.parametrize("shift", [0, 1, 3])
@pytest.mark.parametrize("index_size", [0, 1, 2])
def test_hashtable_enumerates_every_entry(shift, index_size):
    vertices = [enc_unsigned(value) for value in range(7)]
    blob = hashtable(vertices, buckets_shift=shift, index_size=index_size)
    reader = NativeReader(blob)
    table = NativeHashtable(reader, 0)
    assert table.bucket_count == 1 << shift
    values = sorted(reader.decode_unsigned(offset)[0] for offset in table.entries())
    assert values == list(range(7))


def test_hashtable_validation():
    with pytest.raises(ParseError):
        NativeHashtable(NativeReader(bytes([3])), 0)  # entry index size 3
    with pytest.raises(ParseError):
        NativeHashtable(NativeReader(bytes([8 << 2 | 2]) + bytes(8)), 0)  # table does not fit
    with pytest.raises(ParseError):
        NativeHashtable(NativeReader(bytes([32 << 2]) + bytes(8)), 0)  # shift above 31
    bad_range = bytes([0]) + bytes([5, 1])  # start after end
    with pytest.raises(ParseError):
        list(NativeHashtable(NativeReader(bad_range), 0).entries())
    past_end = bytes([0]) + bytes([2, 50])
    with pytest.raises(ParseError):
        list(NativeHashtable(NativeReader(past_end), 0).entries())
    overrun = bytes([0, 2, 4, 0x00, 0x0F, 0, 0, 0, 0])  # entry runs past the bucket's end
    with pytest.raises(ParseError):
        list(NativeHashtable(NativeReader(overrun), 0).entries())


def test_empty_hashtable():
    blob = hashtable([])
    assert list(NativeHashtable(NativeReader(blob), 0).entries()) == []
