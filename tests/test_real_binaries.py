"""Opt-in: analyze real NativeAOT PE files from NATIVEAOT_METHOD_MAP_SAMPLES (a folder).

Each ``*.exe`` / ``*.dll`` in the folder must be a NativeAOT image built by .NET 8, 9 or 10; it must
yield method names with no undecodable entries, and every named address must be inside a code
section. Skipped when the variable is not set.
"""

from __future__ import annotations

import os
import struct

import pytest

from nativeaot_method_map.core.image import Image, Segment
from nativeaot_method_map.core.pipeline import analyze

SAMPLES = os.environ.get("NATIVEAOT_METHOD_MAP_SAMPLES")
if not SAMPLES:
    pytest.skip("set NATIVEAOT_METHOD_MAP_SAMPLES to a folder of NativeAOT PE files", allow_module_level=True)

IMAGE_SCN_MEM_EXECUTE = 0x20000000


def load_pe(path: str) -> Image:
    """Map a PE file's sections at their virtual addresses (zero-filled past the raw data)."""
    with open(path, "rb") as handle:
        data = handle.read()
    header = struct.unpack_from("<I", data, 0x3C)[0]
    sections, optional_size = struct.unpack_from("<H12xH", data, header + 6)
    optional = header + 24
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic == 0x20B:
        image_base, pointer_size = struct.unpack_from("<Q", data, optional + 24)[0], 8
    else:
        image_base, pointer_size = struct.unpack_from("<I", data, optional + 28)[0], 4
    segments = []
    for index in range(sections):
        entry = optional + optional_size + 40 * index
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from("<IIII", data, entry + 8)
        characteristics = struct.unpack_from("<I", data, entry + 36)[0]
        raw = data[raw_pointer:raw_pointer + min(raw_size, virtual_size)]
        raw += bytes(max(virtual_size, len(raw)) - len(raw))
        segments.append(Segment(image_base + virtual_address, raw, bool(characteristics & IMAGE_SCN_MEM_EXECUTE)))
    return Image(segments, pointer_size, image_base)


def _samples():
    return sorted(os.path.join(SAMPLES, name) for name in os.listdir(SAMPLES)
                  if name.lower().endswith((".exe", ".dll")))


@pytest.mark.parametrize("path", _samples(), ids=os.path.basename)
def test_real_nativeaot_image(path):
    image = load_pe(path)
    result = analyze(image)
    assert result.ok, result.message
    assert result.header.layout is not None
    assert result.methods and result.undecodable == 0
    assert all(image.is_executable(method.address) for method in result.methods)
    assert all("::" in method.symbol for method in result.methods)
    assert any(method.framework for method in result.methods)
