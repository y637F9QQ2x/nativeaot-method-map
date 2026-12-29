"""Sections 306/307/301: the InvokeMap, VirtualInvokeMap and TypeMap hashtables."""

from __future__ import annotations

import pytest
from invoke_sample import EETYPES, invoke_image
from naot_builder import CODE_BASE, H, fixups_table, hashtable, invoke_vertex

from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.invokemap import count_hashtable_entries, parse_invoke_map, parse_type_map
from nativeaot_method_map.core.rtr import LAYOUTS, layout_for

FIXUPS_AT = 0x140300000


def _sections(built):
    image = built.segments[1][1]
    base = built.segments[1][0]

    def section(section_id):
        start, size = built.sections[section_id]
        return image[start - base:start - base + size], start

    return section


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: str(layout.major))
def test_invoke_map_entries(layout):
    built, sample = invoke_image(layout)
    section = _sections(built)
    invoke, _ = section(306)
    fixups, fixups_address = section(308)
    calls = []
    parsed = parse_invoke_map(invoke, fixups, fixups_address, layout, calls.append)
    assert calls
    get = next(entry for entry in parsed.entries if entry.address == CODE_BASE + 0x100 and entry.method)
    assert get.method == sample.offsets["m_get"] and get.owner == EETYPES["Box"]
    assert parsed.without_entrypoint == 1
    assert parsed.without_metadata == (1 if layout.invoke_metadata_flag else 0)
    assert sum(1 for entry in parsed.entries if entry.method is None) == parsed.without_metadata


def test_type_map_and_virtual_invoke_map():
    layout = layout_for(16)
    built, sample = invoke_image(layout)
    section = _sections(built)
    fixups, fixups_address = section(308)
    calls = []
    owners = parse_type_map(section(301)[0], fixups, fixups_address, calls.append)
    assert calls
    assert owners[EETYPES["Inner"]] == (int(H.TypeDefinition) << 25) | sample.offsets["Inner"]
    assert count_hashtable_entries(section(307)[0]) == 2


def test_fixup_index_out_of_range():
    layout = layout_for(16)
    fixups = fixups_table([CODE_BASE], FIXUPS_AT)
    with pytest.raises(ParseError):
        parse_invoke_map(hashtable([invoke_vertex(0x20, 4, 0, 7)]), fixups, FIXUPS_AT, layout)
    with pytest.raises(ParseError):
        parse_invoke_map(hashtable([invoke_vertex(0x20, 4, 9, 0)]), fixups, FIXUPS_AT, layout)


def test_metadata_offsets_are_masked():
    layout = layout_for(16)
    fixups = fixups_table([CODE_BASE, CODE_BASE + 4], FIXUPS_AT)
    parsed = parse_invoke_map(hashtable([invoke_vertex(0x20, 0xFFFFFFF, 0, 1)]), fixups, FIXUPS_AT, layout)
    assert parsed.entries[0].method == 0x1FFFFFF and parsed.entries[0].address == CODE_BASE + 4


def test_invoke_and_type_map_entry_caps(monkeypatch):
    from nativeaot_method_map.core import budget

    layout = layout_for(16)
    built, _ = invoke_image(layout)
    section = _sections(built)
    fixups, fixups_address = section(308)
    whole = parse_invoke_map(section(306)[0], fixups, fixups_address, layout)
    assert not whole.truncated
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 3)
    capped = parse_invoke_map(section(306)[0], fixups, fixups_address, layout)
    assert capped.truncated and len(capped.entries) == 3
    warnings = []
    owners = parse_type_map(section(301)[0], fixups, fixups_address, warnings=warnings)
    assert owners and len(warnings) == 0  # exactly 3 entries: the cap is reached only past them
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 2)
    owners = parse_type_map(section(301)[0], fixups, fixups_address, warnings=warnings)
    assert len(owners) == 2 and len(warnings) == 1 and "type map (301)" in warnings[0]
    assert len(parse_type_map(section(301)[0], fixups, fixups_address)) == 2  # no list: still capped
