"""RTR header parsing, validation, version layouts and the signature scan."""

from __future__ import annotations

import struct

import pytest
from naot_builder import CODE_BASE, DATA_BASE, build_image, core_image

from nativeaot_method_map.core import rtr
from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.image import Image, Segment


def _built(major=16, **kwargs):
    return build_image(major, {306: b"\x00" * 8, 313: b"\xfd\xdf\xad\xde" + b"\x00" * 4}, **kwargs)


def test_layouts_cover_net8_net9_net10():
    assert [(layout.major, layout.runtime) for layout in rtr.LAYOUTS] == [(9, ".NET 8"), (10, ".NET 9"),
                                                                         (16, ".NET 10")]
    assert rtr.layout_for(9).token_shift == 24 and rtr.layout_for(9).handle_type_bits == 8
    assert rtr.layout_for(16).token_shift == 25 and rtr.layout_for(16).handle_type_bits == 7
    assert rtr.layout_for(16).offset_mask == 0x1FFFFFF and rtr.layout_for(10).offset_mask == 0xFFFFFF
    assert rtr.layout_for(10).invoke_metadata_flag and not rtr.layout_for(16).invoke_metadata_flag
    assert rtr.layout_for(7) is None and rtr.layout_for(17) is None


def test_section_names():
    assert rtr.section_name(327) == "BlobIdStackTraceMethodRvaToTokenMapping"
    assert rtr.section_name(313) == "EmbeddedMetadata"
    assert rtr.section_name(250) == "Section250"


@pytest.mark.parametrize("pointer_size", [4, 8])
def test_parse_valid_header(pointer_size):
    built = _built(pointer_size=pointer_size, minor=1)
    image = core_image(built)
    header = rtr.parse_header(image, built.header_address)
    assert (header.major, header.minor, header.version) == (16, 1, "16.1")
    assert header.layout is rtr.layout_for(16)
    assert [row.section_id for row in header.rows] == [306, 313]
    row = header.row(313)
    assert row.start == built.sections[313][0] and row.size == 8 and row.name == "EmbeddedMetadata"
    assert header.row(327) is None


def test_row_without_end_pointer():
    start = build_image(16, {306: b"\x00" * 8}).sections[306][0]
    built = build_image(16, {306: b"\x00" * 8}, rows=[(306, 0, start, 0)])
    header = rtr.parse_header(core_image(built), built.header_address)
    assert header.rows[0].end is None and header.rows[0].size is None


def _bad(rows=None, patch=None, **kwargs):
    built = build_image(16, {306: b"\x00" * 8, 313: b"\x00" * 8}, rows=rows, **kwargs)
    image = core_image(built)
    if patch:
        data = bytearray(built.segments[1][1])
        patch(data, built.header_address - DATA_BASE)
        image = Image([Segment(CODE_BASE, built.segments[0][1], True), Segment(DATA_BASE, bytes(data))], 8,
                      built.image_base)
    with pytest.raises(ParseError):
        rtr.parse_header(image, built.header_address)


def test_header_validation_errors():
    start = DATA_BASE + 0x200
    _bad(patch=lambda d, o: d.__setitem__(slice(o, o + 4), b"RTX\x00"))
    _bad(patch=lambda d, o: d.__setitem__(o + 14, 16))  # entry size for 32-bit pointers
    _bad(patch=lambda d, o: d.__setitem__(o + 15, 2))  # entry type
    _bad(patch=lambda d, o: d.__setitem__(slice(o + 12, o + 14), b"\x00\x00"))  # no sections
    _bad(patch=lambda d, o: d.__setitem__(slice(o + 12, o + 14), struct.pack("<H", 1025)))
    _bad(patch=lambda d, o: d.__setitem__(slice(o + 12, o + 14), struct.pack("<H", 1000)))  # table past image
    _bad(rows=[(99, 1, start, start + 4)])  # id below the range
    _bad(rows=[(313, 1, start, start + 4), (306, 1, start, start + 4)])  # not ascending
    _bad(rows=[(306, 1, start, start + 4), (306, 1, start, start + 4)])  # duplicate
    _bad(rows=[(306, 3, start, start + 4)])  # unknown flags
    _bad(rows=[(306, 1, 0x10, 0x20)])  # start outside the image
    _bad(rows=[(306, 1, start, start - 1)])  # end before start
    _bad(rows=[(306, 1, start, DATA_BASE + 0x100000)])  # end past the segment
    _bad(rows=[(306, 0, start, start + 4)])  # end pointer without the flag


def test_scan_finds_the_header_and_skips_noise():
    noise = b"RTR\x00" + b"\x00" * 12 + b"xRTR\x00"  # an aligned bogus header and a misaligned signature
    built = _built(padding=noise)
    result = rtr.scan(core_image(built))
    assert [header.address for header in result.headers] == [built.header_address]
    assert result.signature_hits == 2 and not result.truncated


def test_scan_reports_the_check_callback_and_truncation(monkeypatch):
    built = _built(padding=b"RTR\x00" * 4 * 70)
    calls = []
    result = rtr.scan(core_image(built), check=calls.append)
    assert calls and result.headers
    monkeypatch.setattr(rtr, "MAX_CANDIDATES", 3)
    truncated = rtr.scan(core_image(built))
    assert truncated.truncated and truncated.signature_hits == 3 and not truncated.headers


def test_scan_window_overlap_finds_a_straddling_signature(monkeypatch):
    built = _built()
    offset = built.header_address - DATA_BASE
    monkeypatch.setattr(rtr, "SCAN_WINDOW", offset + 2)  # the window ends inside the signature
    result = rtr.scan(core_image(built))
    assert [header.address for header in result.headers] == [built.header_address]
    monkeypatch.setattr(rtr, "SCAN_WINDOW", 4)
    assert len(rtr.scan(core_image(built)).headers) == 1


def test_executable_segments_are_scanned_only_on_request():
    built = _built()
    code, data = built.segments
    image = Image([Segment(code[0], code[1], True), Segment(data[0], data[1], True)], 8, built.image_base)
    assert rtr.scan(image).headers == ()
    assert len(rtr.scan(image, include_executable=True).headers) == 1
    truncated_pass = rtr.scan(image, include_executable=True)
    assert not truncated_pass.truncated


# bounded, cancellable scan (unaligned matches cost work too)
def _flood(size, prefix=b"x"):
    """A data segment full of signatures, every one of them misaligned."""
    return Image([Segment(0x140001000, (prefix + rtr.SIGNATURE * (size // 4 + 1))[:size], False)], 8,
                 0x140000000)


def test_unaligned_matches_are_polled_and_capped(monkeypatch):
    calls = []
    image = _flood(1 << 16)
    result = rtr.scan(image, check=calls.append)
    assert result.signature_hits == 0 and result.headers == () and not result.truncated
    assert result.matches == (1 << 16) // 4 - 1
    assert len(calls) >= result.matches // rtr.POLL_MATCHES  # polled although nothing aligned was yielded
    monkeypatch.setattr(rtr, "MAX_MATCHES", 100)
    capped = rtr.scan(image, check=calls.append)
    assert capped.truncated and capped.matches == 100 and capped.signature_hits == 0


def test_unaligned_flood_can_be_cancelled():
    class Stop(Exception):
        pass

    seen = []

    def check(message):
        seen.append(message)
        if len(seen) == 3:
            raise Stop

    with pytest.raises(Stop):
        rtr.scan(_flood(1 << 20), check=check)


def test_scan_polls_once_per_window_without_matches(monkeypatch):
    monkeypatch.setattr(rtr, "SCAN_WINDOW", 64)
    calls = []
    image = Image([Segment(0x140001000, bytes(64 * 10), False)], 8, 0x140000000)
    result = rtr.scan(image, check=calls.append)
    assert len(calls) == 10 and result.matches == 0


@pytest.mark.parametrize("seed", range(40))
def test_scan_work_is_bounded_for_random_signature_soup(monkeypatch, seed):
    """Property: whatever the mix of aligned and unaligned signatures, both caps hold and polls keep up."""
    import random

    rng = random.Random(seed)
    monkeypatch.setattr(rtr, "MAX_MATCHES", rng.randint(1, 300))
    monkeypatch.setattr(rtr, "MAX_CANDIDATES", rng.randint(1, 100))
    monkeypatch.setattr(rtr, "SCAN_WINDOW", rng.choice([5, 64, 4096]))
    data = bytearray(rng.randbytes(8192))
    for _ in range(rng.randint(0, 600)):
        position = rng.randrange(0, len(data) - 4)
        data[position:position + 4] = rtr.SIGNATURE
    calls = []
    result = rtr.scan(Image([Segment(0x140001000, bytes(data), False)], 8, 0x140000000), check=calls.append)
    assert result.matches <= rtr.MAX_MATCHES and result.signature_hits <= rtr.MAX_CANDIDATES
    assert result.signature_hits <= result.matches
    assert len(calls) >= result.matches // rtr.POLL_MATCHES
    expected = bytes(data).count(rtr.SIGNATURE)  # non-overlapping count is a lower bound of all matches
    if not result.truncated:
        assert result.matches >= expected


def test_empty_section_at_the_segment_end_is_accepted():
    built = build_image(16, {313: b"\x00" * 8, 327: b""})
    image = core_image(built)
    header = rtr.parse_header(image, built.header_address)
    row = header.row(327)
    assert row.size == 0 and row.start == DATA_BASE + len(built.segments[1][1])
    end = DATA_BASE + len(build_image(16, {306: b"\x00" * 8, 313: b"\x00" * 8}).segments[1][1])
    _bad(rows=[(306, 1, end + 8, end + 8)])  # an empty section past the end is still rejected
    _bad(rows=[(306, 0, end, 0)])  # no end pointer: a start at the end is outside the image
