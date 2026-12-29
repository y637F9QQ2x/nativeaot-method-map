"""Seeded mutation fuzzing of every parser: only ParseError may escape, and output stays bounded.

Functional only: no wall-clock assertion runs here (set NATIVEAOT_METHOD_MAP_PERF=1 to also check a
generous time budget on a fast machine).
"""

from __future__ import annotations

import os
import random
import struct
import time

import pytest
from invoke_sample import invoke_image
from naot_builder import DATA_BASE, core_image, sample_image, sample_metadata

from nativeaot_method_map.core import names, rtr
from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.image import Image, Segment
from nativeaot_method_map.core.invokemap import count_hashtable_entries, parse_invoke_map, parse_type_map
from nativeaot_method_map.core.metadata import Handle, HandleType, MetadataReader
from nativeaot_method_map.core.methodmap import parse_method_map
from nativeaot_method_map.core.nativeformat import NativeHashtable, NativeReader
from nativeaot_method_map.core.pipeline import analyze
from nativeaot_method_map.core.rtr import LAYOUTS, layout_for

MUTATIONS = 2000
PERF = bool(os.environ.get("NATIVEAOT_METHOD_MAP_PERF"))
SEED = 20261228


def mutate(data: bytes, rng: random.Random) -> bytes:
    buf = bytearray(data)
    choice = rng.randrange(6)
    if not buf:
        return bytes(rng.randrange(256) for _ in range(rng.randrange(1, 16)))
    if choice == 0:  # bit flips
        for _ in range(rng.randrange(1, 9)):
            index = rng.randrange(len(buf))
            buf[index] ^= 1 << rng.randrange(8)
    elif choice == 1:  # truncation
        del buf[rng.randrange(len(buf)):]
    elif choice == 2:  # inflated length or count field
        index = rng.randrange(len(buf))
        buf[index:index + 5] = rng.choice([b"\x0f\xff\xff\xff\x7f", b"\x0f\xff\xff\xff\xff", b"\xfe", b"\xff\xff"])
    elif choice == 3:  # random bytes
        index = rng.randrange(len(buf))
        for offset in range(rng.randrange(1, 12)):
            if index + offset < len(buf):
                buf[index + offset] = rng.randrange(256)
    elif choice == 4:  # a random 32-bit value
        index = rng.randrange(max(1, len(buf) - 3))
        buf[index:index + 4] = struct.pack("<I", rng.choice([0, 0xFFFFFFFF, 0x7FFFFFFF, rng.getrandbits(32)]))
    else:  # duplicated slice
        start = rng.randrange(len(buf))
        buf[start:start] = buf[start:start + rng.randrange(1, 32)]
    return bytes(buf)


class _Timer:
    def __enter__(self):
        self.start = time.perf_counter()
        return self

    def __exit__(self, *exc):
        self.elapsed = time.perf_counter() - self.start
        return False


def _budget(timer: _Timer, seconds: float) -> None:
    if PERF:
        assert timer.elapsed < seconds, timer.elapsed


def test_nativeformat_reader_and_hashtable():
    rng = random.Random(SEED)
    seed_data = bytes(range(64)) + b"\x0f\x01\x00\x00\x00\xfe\x7e\x05\x02"
    with _Timer() as timer:
        for _ in range(MUTATIONS):
            reader = NativeReader(mutate(seed_data, rng))
            offset = rng.randrange(reader.size + 2)
            for call in (reader.decode_unsigned, reader.decode_signed, reader.decode_string, reader.relative_offset):
                try:
                    call(offset)
                except ParseError:
                    pass
            try:
                entries = list(NativeHashtable(reader, 0).entries())
                assert len(entries) <= reader.size
                assert all(0 <= entry < reader.size for entry in entries)
            except ParseError:
                pass
    _budget(timer, 10)


def test_rtr_header_parser():
    rng = random.Random(SEED + 1)
    built, _ = sample_image(layout_for(16))
    code, data = built.segments
    offset = built.header_address - DATA_BASE
    for _ in range(MUTATIONS):
        mutated = bytearray(data[1])
        mutated[offset:offset + 64] = mutate(bytes(mutated[offset:offset + 64]), rng)[:64].ljust(64, b"\x00")
        image = Image([Segment(code[0], code[1], True), Segment(DATA_BASE, bytes(mutated))], 8, built.image_base)
        try:
            header = rtr.parse_header(image, built.header_address)
        except ParseError:
            continue
        assert 0 < len(header.rows) <= rtr.MAX_SECTIONS
        for row in header.rows:
            assert image.contains(row.start)
            assert row.end is None or image.contains(row.start, row.end - row.start)


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: str(layout.major))
def test_metadata_records_and_formatter(layout):
    rng = random.Random(SEED + layout.major)
    sample = sample_metadata(layout)
    kinds = [(HandleType.TypeDefinition, sample.offsets["Box"]), (HandleType.TypeDefinition, sample.offsets["Inner"]),
             (HandleType.TypeSpecification, sample.offsets["spec_box_int"]),
             (HandleType.TypeReference, sample.offsets["NestedRef"])]
    with _Timer() as timer:
        for _ in range(MUTATIONS):
            blob = mutate(sample.blob, rng)
            try:
                md = MetadataReader(blob, layout)
            except ParseError:
                continue
            formatter = names.NameFormatter(md)
            for kind, offset in kinds:
                handle = Handle(kind, offset)
                try:
                    context = formatter.type_context(handle)
                    text = formatter.type_name(handle, context=context)
                    assert len(text) <= (names.MAX_DEPTH + 2) * (names.MAX_NAME_CHARS + 2)
                    formatter.namespace_and_assembly(handle)
                    formatter.parameters(sample.offsets["sig_convert"], context)
                    formatter.is_value_type(sample.offsets["Point"])
                except ParseError:
                    pass
            for read in (md.scope_definitions, lambda: md.method(sample.offsets["m_convert"]),
                         lambda: md.namespace_definition(sample.offsets["ns_demo"]),
                         lambda: md.string_array(sample.offsets["method_args"])):
                try:
                    read()
                except ParseError:
                    pass
    _budget(timer, 30)


def _section(built, section_id):
    start, size = built.sections[section_id]
    base, data = built.segments[1][0], built.segments[1][1]
    return data[start - base:start - base + size], start


def test_method_map_parser():
    rng = random.Random(SEED + 2)
    layout = layout_for(16)
    built, sample = sample_image(layout)
    md = MetadataReader(sample.blob, layout)
    blob, address = _section(built, 327)
    for _ in range(MUTATIONS):
        mutated = mutate(blob, rng)
        try:
            parsed = parse_method_map(mutated, address, md)
        except ParseError:
            continue
        assert len(parsed.entries) == parsed.declared_count <= len(mutated) // 5


@pytest.mark.parametrize("section_id", [306, 308, 301])
def test_invoke_and_type_map_parsers(section_id):
    rng = random.Random(SEED + section_id)
    layout = layout_for(10)
    built, _ = invoke_image(layout)
    invoke, _ = _section(built, 306)
    fixups, fixups_address = _section(built, 308)
    type_map, _ = _section(built, 301)
    for _ in range(MUTATIONS):
        parts = {306: invoke, 308: fixups, 301: type_map}
        parts[section_id] = mutate(parts[section_id], rng)
        try:
            parsed = parse_invoke_map(parts[306], parts[308], fixups_address, layout)
            assert len(parsed.entries) <= len(parts[306])
        except ParseError:
            pass
        try:
            owners = parse_type_map(parts[301], parts[308], fixups_address)
            assert len(owners) <= len(parts[301])
            count_hashtable_entries(parts[301])
        except ParseError:
            pass


@pytest.mark.parametrize("which", ["stacktrace", "invokemap"])
def test_whole_pipeline_never_raises(which):
    rng = random.Random(SEED + len(which))
    layout = layout_for(16 if which == "stacktrace" else 9)
    built = sample_image(layout)[0] if which == "stacktrace" else invoke_image(layout)[0]
    code, data = built.segments
    with _Timer() as timer:
        for _ in range(MUTATIONS):
            mutated = mutate(data[1], rng)
            image = Image([Segment(code[0], code[1], True), Segment(DATA_BASE, mutated)], 8, built.image_base)
            result = analyze(image)
            assert result.status in ("ok", "no_header", "unsupported_version", "no_method_map", "error")
            assert len(result.methods) <= max(result.entries, 0)
            for method in result.methods:
                assert image.is_executable(method.address)
                assert len(method.symbol) <= names.MAX_NAME_CHARS and len(method.signature) <= names.MAX_NAME_CHARS
    _budget(timer, 60)


def test_mutator_covers_every_strategy():
    rng = random.Random(SEED)
    outputs = {mutate(b"abcdefgh" * 4, rng) for _ in range(200)}
    assert len(outputs) > 100 and mutate(b"", rng)
    assert core_image(sample_image()[0]).segments
