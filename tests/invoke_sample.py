"""An image whose methods are named only through the reflection InvokeMap (no stack trace entries)."""

from __future__ import annotations

import struct

from naot_builder import (CODE_BASE, DATA_BASE, H, build_image, fixups_table, hashtable, invoke_vertex,
                          sample_metadata, type_map_vertex)

#: MethodTable stand-ins (any data addresses work: they are only compared).
EETYPES = {"Box": DATA_BASE + 0x10, "Inner": DATA_BASE + 0x18, "Point": DATA_BASE + 0x20,
           "Unknown": DATA_BASE + 0x28}


def invoke_image(layout, with_type_map: bool = True, empty_stack_trace: bool = True, virtual: bool = True,
                 stack_trace: bytes = struct.pack("<i", 0)):
    sample = sample_metadata(layout)
    o = sample.offsets
    targets = [EETYPES["Box"], EETYPES["Inner"], EETYPES["Point"], EETYPES["Unknown"],
               CODE_BASE + 0x100, CODE_BASE + 0x110, CODE_BASE + 0x120, CODE_BASE + 0x130, CODE_BASE + 0x140,
               DATA_BASE + 0x1000000]  # the last one points outside the image
    meta = 0x04 if layout.invoke_metadata_flag else 0
    entry = 0x20
    vertices = [
        invoke_vertex(meta | entry, o["m_get"], 0, 4),  # Box.Get
        invoke_vertex(meta | entry, o["m_sum"], 1, 5),  # Inner.Sum (shared record, resolved by the TypeMap)
        invoke_vertex(meta | entry, o["m_sum"], 2, 6),  # Point.Sum (value type: unboxing stub)
        invoke_vertex(meta | entry | 0x02, o["m_convert"], 0, 7),  # Box.Convert<U> (IsGenericMethod)
        invoke_vertex(meta, o["m_get"], 0, None),  # no entry point
        invoke_vertex(meta | entry, o["m_sum"], 3, 8),  # shared record, owner not in the TypeMap: ambiguous
        invoke_vertex(meta | entry, o["sig_sum"], 3, 8),  # not a method any type lists: ambiguous
        invoke_vertex(meta | entry, o["m_get"], 0, 9),  # entry point outside the image
    ]
    if layout.invoke_metadata_flag:
        vertices.append(invoke_vertex(entry, 0x1234, 0, 4))  # a native layout signature, not metadata
    type_map = [type_map_vertex(index, (int(H.TypeDefinition) << layout.token_shift) | o[name])
                for index, name in enumerate(("Box", "Inner", "Point"))]
    sections = {
        306: hashtable(vertices, buckets_shift=1),
        308: lambda address: fixups_table(targets, address),
        313: sample.blob,
    }
    if with_type_map:
        sections[301] = hashtable(type_map)
    if empty_stack_trace:
        sections[327] = stack_trace  # count 0 by default; b"" is a zero-length section
    if virtual:
        sections[307] = hashtable([b"\x00\x00", b"\x02\x02"])
    return build_image(layout.major, sections), sample
