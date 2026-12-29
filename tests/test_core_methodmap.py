"""Section 327: the stack trace method map command stream."""

from __future__ import annotations

import struct

import pytest
from naot_builder import CODE_BASE, H, sample_entries, sample_metadata, stack_trace_map

from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.metadata import Handle, MetadataReader
from nativeaot_method_map.core.methodmap import parse_method_map
from nativeaot_method_map.core.rtr import LAYOUTS, layout_for

ADDRESS = 0x140200000


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: str(layout.major))
def test_entries_carry_state_between_commands(layout):
    sample = sample_metadata(layout)
    md = MetadataReader(sample.blob, layout)
    entries = sample_entries(sample)
    entries.insert(1, dict(entries[0], target=CODE_BASE + 0x18))  # same owner, name and signature: no updates
    method_map = parse_method_map(stack_trace_map(entries, ADDRESS, layout), ADDRESS, md)
    assert method_map.declared_count == len(entries) == len(method_map.entries)
    first, repeat, generic = method_map.entries[:3]
    assert first.address == CODE_BASE + 0x10 and repeat.address == CODE_BASE + 0x18
    assert first.owning_type == repeat.owning_type == Handle(H.TypeDefinition, sample.offsets["Box"])
    assert repeat.name == first.name and repeat.signature == first.signature and repeat.generic_arguments == 0
    assert generic.generic_arguments == sample.offsets["method_args"]
    assert generic.owning_type == Handle(H.TypeSpecification, sample.offsets["spec_box_int"])
    assert method_map.entries[3].generic_arguments == 0  # a plain signature update clears the generic args
    assert method_map.entries[-1].hidden and not first.hidden


def test_hidden_entry_without_owner():
    layout = layout_for(16)
    md = MetadataReader(sample_metadata(layout).blob, layout)
    blob = stack_trace_map([dict(target=CODE_BASE, hidden=True)], ADDRESS, layout)
    entry = parse_method_map(blob, ADDRESS, md).entries[0]
    assert entry.hidden and entry.owning_type.is_nil and entry.name == 0


def test_empty_map():
    layout = layout_for(9)
    md = MetadataReader(sample_metadata(layout).blob, layout)
    assert parse_method_map(struct.pack("<i", 0), ADDRESS, md).entries == ()


def test_progress_callback_is_called():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    calls = []
    parse_method_map(stack_trace_map(sample_entries(sample), ADDRESS, layout), ADDRESS,
                     MetadataReader(sample.blob, layout), calls.append)
    assert calls


@pytest.mark.parametrize("blob", [
    b"\x01\x00",  # shorter than the count
    struct.pack("<i", -1),  # negative count
    struct.pack("<i", 2) + b"\x03" + bytes(4) + b"\x00" + bytes(4),  # declares more than it holds
    struct.pack("<i", 1) + b"\x20" + struct.pack("<i", 0),  # unknown command bit
    struct.pack("<i", 1) + b"\x01\x00\x00",  # truncated owner token
    struct.pack("<i", 1) + b"\x00\x00\x00",  # truncated relative pointer
    struct.pack("<i", 0) + b"\x00" + struct.pack("<i", 0),  # holds more than it declares
    struct.pack("<i", 100) + b"\x00" * 10,  # count larger than the bytes allow
])
def test_malformed_maps_raise(blob):
    layout = layout_for(16)
    md = MetadataReader(sample_metadata(layout).blob, layout)
    with pytest.raises(ParseError):
        parse_method_map(blob, ADDRESS, md)


def test_offsets_are_masked_per_layout():
    layout = layout_for(9)
    md = MetadataReader(sample_metadata(layout).blob, layout)
    entry = dict(target=CODE_BASE, owner=(0x3A << 24) | 0x10, name=0x3FFFFFF, signature=0x2FFFFFF, generic=0x1FFFFFF)
    parsed = parse_method_map(stack_trace_map([entry], ADDRESS, layout), ADDRESS, md).entries[0]
    assert (parsed.name, parsed.signature, parsed.generic_arguments) == (0xFFFFFF, 0xFFFFFF, 0xFFFFFF)


def test_empty_section_is_an_empty_map():
    md = MetadataReader(sample_metadata(layout_for(16)).blob, layout_for(16))
    parsed = parse_method_map(b"", ADDRESS, md)
    assert parsed.entries == () and parsed.declared_count == 0 and not parsed.truncated
    for short in (b"\x00", b"\x00\x00\x00"):
        with pytest.raises(ParseError):
            parse_method_map(short, ADDRESS, md)


def test_entry_cap_stops_reading_and_flags_the_map(monkeypatch):
    from nativeaot_method_map.core import budget

    layout = layout_for(16)
    sample = sample_metadata(layout)
    md = MetadataReader(sample.blob, layout)
    blob = stack_trace_map(sample_entries(sample), ADDRESS, layout)
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 2)
    parsed = parse_method_map(blob, ADDRESS, md)
    assert len(parsed.entries) == 2 and parsed.declared_count == 5 and parsed.truncated
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 5)
    whole = parse_method_map(blob, ADDRESS, md)
    assert len(whole.entries) == 5 and not whole.truncated
