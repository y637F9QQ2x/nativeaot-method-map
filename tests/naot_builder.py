"""Builds synthetic NativeAOT images for the tests: NativeFormat metadata, the stack trace method map,
the InvokeMap/TypeMap hashtables, the CommonFixupsTable and the RTR header.

The encodings mirror what the dotnet/runtime ILCompiler writes (see the core modules' docstrings),
so the core is exercised against hand-built streams with known answers. Forward references are
written in the 5-byte fixed integer form and patched when :meth:`MetadataBuilder.finish` runs.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from nativeaot_method_map.core.metadata import HandleType as H
from nativeaot_method_map.core.rtr import LAYOUTS, Layout, layout_for

CODE_BASE = 0x140001000
DATA_BASE = 0x140100000
IMAGE_BASE = 0x140000000
#: Bases for 32-bit images.
CODE_BASE_32 = 0x401000
DATA_BASE_32 = 0x500000
IMAGE_BASE_32 = 0x400000


def enc_unsigned(value: int) -> bytes:
    if value < 0x80:
        return bytes([value << 1])
    if value < 0x4000:
        return bytes([((value << 2) | 1) & 0xFF, value >> 6])
    if value < 0x200000:
        return bytes([((value << 3) | 3) & 0xFF, (value >> 5) & 0xFF, value >> 13])
    if value < 0x10000000:
        return bytes([((value << 4) | 7) & 0xFF, (value >> 4) & 0xFF, (value >> 12) & 0xFF, value >> 20])
    return b"\x0f" + struct.pack("<I", value & 0xFFFFFFFF)


def enc_signed(value: int) -> bytes:
    if -0x40 <= value < 0x40:
        return bytes([(value << 1) & 0xFF])
    if -0x2000 <= value < 0x2000:
        return bytes([((value << 2) | 1) & 0xFF, (value >> 6) & 0xFF])
    if -0x100000 <= value < 0x100000:
        return bytes([((value << 3) | 3) & 0xFF, (value >> 5) & 0xFF, (value >> 13) & 0xFF])
    if -0x8000000 <= value < 0x8000000:
        return bytes([((value << 4) | 7) & 0xFF, (value >> 4) & 0xFF, (value >> 12) & 0xFF, (value >> 20) & 0xFF])
    return b"\x0f" + struct.pack("<i", value)


def fixed_unsigned(value: int) -> bytes:
    return b"\x0f" + struct.pack("<I", value)


class Ref:
    """A record offset that is filled in later."""

    def __init__(self) -> None:
        self.offset: int | None = None

    def set(self, offset: int) -> int:
        self.offset = offset
        return offset


class MetadataBuilder:
    """Writes NativeFormat metadata records; every writer returns the record's offset."""

    def __init__(self, layout: Layout, scopes: int = 1) -> None:
        self.layout = layout
        self.buf = bytearray(struct.pack("<I", 0xDEADDFFD))
        self._patches: list[tuple[int, Ref, int | None]] = []
        self._strings: dict[str, int] = {}
        self.scopes = [Ref() for _ in range(scopes)]
        self.buf += enc_unsigned(scopes)
        for ref in self.scopes:
            self._typed(ref)

    # field writers
    def _u(self, value: int) -> None:
        self.buf += enc_unsigned(value)

    def _s(self, value: int) -> None:
        self.buf += enc_signed(value)

    def _typed(self, value) -> None:
        if isinstance(value, Ref):
            self._patches.append((len(self.buf), value, None))
            self.buf += fixed_unsigned(0)
        else:
            self._u(value)

    def _handle(self, handle) -> None:
        if handle is None:
            self._u(0)
            return
        kind, value = handle
        if isinstance(value, Ref):
            self._patches.append((len(self.buf), value, int(kind)))
            self.buf += fixed_unsigned(0)
        else:
            self._u(self.raw_handle(kind, value))

    def raw_handle(self, kind, offset: int) -> int:
        return (offset << self.layout.handle_type_bits) | int(kind)

    def token(self, kind, offset: int) -> int:
        return (int(kind) << self.layout.token_shift) | offset

    def _typed_list(self, values) -> None:
        self._u(len(values))
        for value in values:
            self._typed(value)

    def _handle_list(self, handles) -> None:
        self._u(len(handles))
        for handle in handles:
            self._handle(handle)

    def _begin(self) -> int:
        return len(self.buf)

    # records
    def string(self, text: str) -> int:
        if text in self._strings:
            return self._strings[text]
        offset = self._begin()
        data = text.encode("utf-8")
        self._u(len(data))
        self.buf += data
        self._strings[text] = offset
        return offset

    def string_array(self, texts) -> int:
        handles = [(H.ConstantStringValue, self.string(text)) for text in texts]
        offset = self._begin()
        self._handle_list(handles)
        return offset

    def scope_definition(self, name: str, root, version=(1, 0, 0, 0), index: int = 0) -> int:
        name_offset = self.string(name)
        offset = self._begin()
        self._u(0)  # flags
        self._typed(name_offset)
        self._u(0)  # hash algorithm
        for part in version:
            self._u(part)
        self._u(0)  # public key (empty)
        self._typed(0)  # culture
        self._typed(root)
        self._typed(0)  # entry point
        self._typed(0)  # global module type
        self._u(0)  # custom attributes
        self._typed(0)  # module name
        self._u(0)  # mvid
        self._u(0)  # module custom attributes
        self.scopes[index].set(offset)
        return offset

    def scope_reference(self, name: str, version=(8, 0, 0, 0)) -> int:
        name_offset = self.string(name)
        offset = self._begin()
        self._u(0)
        self._typed(name_offset)
        for part in version:
            self._u(part)
        self._u(0)  # public key or token
        self._typed(0)  # culture
        return offset

    def namespace_definition(self, parent, name: str, types=(), namespaces=()) -> int:
        name_offset = self.string(name) if name else 0
        offset = self._begin()
        self._handle(parent)
        self._typed(name_offset)
        self._typed_list(list(types))
        self._u(0)  # type forwarders
        self._typed_list(list(namespaces))
        return offset

    def namespace_reference(self, parent, name: str) -> int:
        name_offset = self.string(name) if name else 0
        offset = self._begin()
        self._handle(parent)
        self._typed(name_offset)
        return offset

    def type_definition(self, namespace, name: str, base=None, enclosing=0, nested=(), methods=(),
                        generic_parameters=(), flags: int = 0) -> int:
        name_offset = self.string(name)
        offset = self._begin()
        self._u(flags)
        self._handle(base)
        self._typed(namespace)
        self._typed(name_offset)
        self._u(0)  # size
        self._u(0)  # packing size
        self._typed(enclosing)
        self._typed_list(list(nested))
        self._typed_list(list(methods))
        self._u(1)  # fields: one entry, skipped by the reader
        self._u(0)
        self._u(0)  # properties
        self._u(0)  # events
        self._typed_list(list(generic_parameters))
        self._u(0)  # interfaces
        self._u(0)  # custom attributes
        return offset

    def type_reference(self, parent, name: str) -> int:
        name_offset = self.string(name)
        offset = self._begin()
        self._handle(parent)
        self._typed(name_offset)
        return offset

    def type_specification(self, signature) -> int:
        offset = self._begin()
        self._handle(signature)
        return offset

    def type_instantiation(self, generic_type, arguments) -> int:
        offset = self._begin()
        self._handle(generic_type)
        self._handle_list(list(arguments))
        return offset

    def method_signature(self, parameters=(), return_type=None, generic_count: int = 0) -> int:
        offset = self._begin()
        self._u(0)  # calling convention
        self._s(generic_count)
        self._handle(return_type)
        self._handle_list(list(parameters))
        self._u(0)  # varargs
        return offset

    def method(self, name: str, signature: int, flags: int = 0, generic_parameters=()) -> int:
        name_offset = self.string(name)
        offset = self._begin()
        self._u(flags)
        self._u(0)  # impl flags
        self._typed(name_offset)
        self._typed(signature)
        self._u(0)  # parameters
        self._typed_list(list(generic_parameters))
        self._u(0)  # custom attributes
        return offset

    def generic_parameter(self, number: int, name: str) -> int:
        name_offset = self.string(name)
        offset = self._begin()
        self._u(number)
        self._u(0)  # flags
        self._u(0)  # kind
        self._typed(name_offset)
        self._u(0)  # constraints
        self._u(0)  # custom attributes
        return offset

    def single(self, handle) -> int:
        """SZArray, Pointer and ByReference signatures."""
        offset = self._begin()
        self._handle(handle)
        return offset

    def array(self, element, rank: int) -> int:
        offset = self._begin()
        self._handle(element)
        self._s(rank)
        self._u(0)  # sizes
        self._u(0)  # lower bounds
        return offset

    def variable(self, number: int) -> int:
        offset = self._begin()
        self._s(number)
        return offset

    def function_pointer(self, signature: int) -> int:
        offset = self._begin()
        self._typed(signature)
        return offset

    def modified_type(self, modifier, inner, optional: bool = False) -> int:
        offset = self._begin()
        self.buf.append(1 if optional else 0)
        self._handle(modifier)
        self._handle(inner)
        return offset

    def finish(self) -> bytes:
        for position, ref, kind in self._patches:
            assert ref.offset is not None, "unresolved forward reference"
            value = ref.offset if kind is None else self.raw_handle(kind, ref.offset)
            self.buf[position:position + 5] = fixed_unsigned(value)
        return bytes(self.buf)


# a small sample program
@dataclass
class Sample:
    """A metadata blob plus the record offsets the tests refer to."""

    layout: Layout
    blob: bytes
    offsets: dict = field(default_factory=dict)


def sample_metadata(layout: Layout) -> Sample:
    """Metadata for: namespace Demo.App { class Box<T> { T Get(); U Convert<U>(T[], ref int, int*) };
    class Outer { class Inner { static void Run(string) } }; struct Point { int Sum() } } plus a
    framework type System.Console with WriteLine(string), declared in assembly System.Console.

    The record for ``Point.Sum`` is shared by ``Outer.Inner`` (as NativeFormat metadata does for
    identical records) to exercise owner resolution.
    """
    md = MetadataBuilder(layout, scopes=2)
    o = {}
    core = md.scope_reference("System.Private.CoreLib")
    ns_system_ref = md.namespace_reference((H.ScopeReference, core), "System")
    o["String"] = md.type_reference((H.NamespaceReference, ns_system_ref), "String")
    o["Int32"] = md.type_reference((H.NamespaceReference, ns_system_ref), "Int32")
    o["ValueType"] = md.type_reference((H.NamespaceReference, ns_system_ref), "ValueType")
    o["NestedRef"] = md.type_reference((H.TypeReference, o["String"]), "Nested")  # a nested type reference
    string = (H.TypeReference, o["String"])
    int32 = (H.TypeReference, o["Int32"])
    o["T_param"] = md.generic_parameter(0, "T")
    o["U_param"] = md.generic_parameter(0, "U")
    t_var = md.variable(0)
    u_var = md.variable(0)
    t_array = md.single((H.TypeVariableSignature, t_var))
    byref_int = md.single(int32)
    ptr_int = md.single(int32)
    o["sig_get"] = md.method_signature([], (H.TypeVariableSignature, t_var))
    o["sig_convert"] = md.method_signature([(H.SZArraySignature, t_array), (H.ByReferenceSignature, byref_int),
                                            (H.PointerSignature, ptr_int), (H.MethodTypeVariableSignature, u_var)],
                                           None, 1)
    o["sig_run"] = md.method_signature([string])
    o["sig_sum"] = md.method_signature([])
    o["m_get"] = md.method("Get", o["sig_get"])
    o["m_convert"] = md.method("Convert", o["sig_convert"], generic_parameters=[o["U_param"]])
    o["m_run"] = md.method("Run", o["sig_run"], flags=0x10)
    o["m_sum"] = md.method("Sum", o["sig_sum"])
    o["m_writeline"] = md.method("WriteLine", o["sig_run"], flags=0x10)
    ns_demo, ns_root_app, ns_system, ns_root_fx = Ref(), Ref(), Ref(), Ref()  # ns_demo is "Demo.App"
    o["Box"] = md.type_definition(ns_demo, "Box`1", methods=[o["m_get"], o["m_convert"]],
                                  generic_parameters=[o["T_param"]])
    outer = Ref()
    o["Inner"] = md.type_definition(0, "Inner", enclosing=outer, methods=[o["m_run"], o["m_sum"]])
    outer.set(md.type_definition(ns_demo, "Outer", nested=[o["Inner"]]))
    o["Outer"] = outer.offset
    o["Point"] = md.type_definition(ns_demo, "Point", base=(H.TypeReference, o["ValueType"]), methods=[o["m_sum"]])
    o["Console"] = md.type_definition(ns_system, "Console", methods=[o["m_writeline"]])
    # Box<int>: a type specification over an instantiation.
    o["inst_box_int"] = md.type_instantiation((H.TypeDefinition, o["Box"]), [int32])
    o["spec_box_int"] = md.type_specification((H.TypeInstantiationSignature, o["inst_box_int"]))
    o["method_args"] = md.string_array(["System.String"])
    app_scope, fx_scope, ns_demo_outer = Ref(), Ref(), Ref()
    ns_demo.set(md.namespace_definition((H.NamespaceDefinition, ns_demo_outer), "App",
                                        [o["Box"], o["Outer"], o["Point"]], []))
    ns_demo_outer.set(md.namespace_definition((H.NamespaceDefinition, ns_root_app), "Demo", [], [ns_demo.offset]))
    ns_root_app.set(md.namespace_definition((H.ScopeDefinition, app_scope), "", [], [ns_demo_outer.offset]))
    ns_system.set(md.namespace_definition((H.NamespaceDefinition, ns_root_fx), "System", [o["Console"]], []))
    ns_root_fx.set(md.namespace_definition((H.ScopeDefinition, fx_scope), "", [], [ns_system.offset]))
    app_scope.set(md.scope_definition("aotapp", ns_root_app.offset, index=0))
    fx_scope.set(md.scope_definition("System.Console", ns_root_fx.offset, index=1))
    o["ns_demo"] = ns_demo.offset
    return Sample(layout, md.finish(), o)


# sections and the image
def stack_trace_map(entries, address: int, layout: Layout, declared: int | None = None) -> bytes:
    """Encode section 327. ``entries``: dicts with ``target`` and optional ``owner`` (token), ``name``,
    ``signature``, ``generic`` (string array offset) and ``hidden``; ``address`` is the section start."""
    buf = bytearray(struct.pack("<i", len(entries) if declared is None else declared))
    current = {"owner": None, "name": None, "signature": None, "generic": None}
    for entry in entries:
        command = 0
        body = bytearray()
        if entry.get("owner") is not None and entry["owner"] != current["owner"]:
            command |= 0x01
            body += struct.pack("<I", entry["owner"])
            current["owner"] = entry["owner"]
        if entry.get("name") is not None and entry["name"] != current["name"]:
            command |= 0x02
            body += enc_unsigned(entry["name"])
            current["name"] = entry["name"]
        signature, generic = entry.get("signature"), entry.get("generic")
        if signature is not None and (signature, generic) != (current["signature"], current["generic"]):
            if generic:
                command |= 0x08
                body += enc_unsigned(signature) + enc_unsigned(generic)
            else:
                command |= 0x04
                body += enc_unsigned(signature)
            current["signature"], current["generic"] = signature, generic
        if entry.get("hidden"):
            command |= 0x10
        buf.append(command)
        buf += body
        field_address = address + len(buf)
        buf += struct.pack("<i", entry["target"] - field_address)
    return bytes(buf)


def hashtable(vertices, buckets_shift: int = 0, index_size: int = 2) -> bytes:
    """A NativeFormat hashtable at offset 0 whose entries point at ``vertices`` (encoded bytes)."""
    buckets = 1 << buckets_shift
    entry_bytes = 1 << index_size
    table_size = (buckets + 1) * entry_bytes
    # Distribute entries round-robin over the buckets.
    per_bucket = [[] for _ in range(buckets)]
    for index, vertex in enumerate(vertices):
        per_bucket[index % buckets].append(vertex)
    entry_region = bytearray()
    bounds = []
    entry_positions = []
    for bucket in per_bucket:
        bounds.append(table_size + len(entry_region))
        for vertex in bucket:
            entry_positions.append((len(entry_region), vertex))
            entry_region += b"\x00" + fixed_unsigned(0)  # low hash byte + relative offset placeholder
    bounds.append(table_size + len(entry_region))
    vertex_region = bytearray()
    vertex_offsets = []
    for _, vertex in entry_positions:
        vertex_offsets.append(len(vertex_region))
        vertex_region += vertex
    out = bytearray([(buckets_shift << 2) | index_size])
    fmt = {0: "<B", 1: "<H", 2: "<I"}[index_size]
    for bound in bounds:
        out += struct.pack(fmt, bound)
    entries_start = len(out)
    vertices_start = entries_start + len(entry_region)
    for (position, _), vertex_offset in zip(entry_positions, vertex_offsets, strict=True):
        field_position = entries_start + position + 1
        delta = vertices_start + vertex_offset - field_position
        entry_region[position + 1:position + 6] = b"\x0f" + struct.pack("<i", delta)
    return bytes(out + entry_region + vertex_region)


def invoke_vertex(flags: int, handle_value: int, owner_index: int, entry_index: int | None) -> bytes:
    data = enc_unsigned(flags) + enc_unsigned(handle_value) + enc_unsigned(owner_index)
    if entry_index is not None:
        data += enc_unsigned(entry_index)
    return data + enc_unsigned(0)  # an invoke stub index the reader skips


def type_map_vertex(owner_index: int, token: int) -> bytes:
    return enc_unsigned(owner_index) + enc_unsigned(token)


def fixups_table(targets, address: int) -> bytes:
    return b"".join(struct.pack("<i", target - (address + 4 * index)) for index, target in enumerate(targets))


@dataclass
class Built:
    segments: list
    header_address: int
    image_base: int
    pointer_size: int
    sections: dict


def build_image(major: int, sections: dict, pointer_size: int = 8, code_size: int = 0x2000,
                header_offset: int = 0x40, rows=None, minor: int = 0, padding: bytes = b"") -> Built:
    """Lay out a code segment and a data segment holding the RTR header and ``sections``.

    ``sections`` maps section ids to bytes or to a callable ``f(address) -> bytes`` (for blobs with
    relative pointers). ``rows`` may override the header rows (list of (id, flags, start, end)).
    """
    code_base, data_base, image_base = ((CODE_BASE, DATA_BASE, IMAGE_BASE) if pointer_size == 8
                                        else (CODE_BASE_32, DATA_BASE_32, IMAGE_BASE_32))
    data = bytearray(padding)
    data += bytes((-len(data) - 0) % 16)
    data += bytes(header_offset)
    header_address = data_base + len(data)
    entry_size = 8 + 2 * pointer_size
    ids = sorted(sections)
    header_size = 16 + entry_size * len(ids)
    cursor = len(data) + header_size
    cursor += (-cursor) % 16
    placed = {}
    blobs = bytearray()
    for section_id in ids:
        address = data_base + cursor + len(blobs)
        content = sections[section_id]
        content = content(address) if callable(content) else content
        placed[section_id] = (address, len(content))
        blobs += content
        blobs += bytes((-len(blobs)) % 8)
    pack_pointer = "<Q" if pointer_size == 8 else "<I"
    header = bytearray(b"RTR\x00" + struct.pack("<HHIHBB", major, minor, 0,
                                                len(ids) if rows is None else len(rows), entry_size, 1))
    for row in rows if rows is not None else [(i, 1, placed[i][0], placed[i][0] + placed[i][1]) for i in ids]:
        section_id, flags, start, end = row
        header += struct.pack("<ii", section_id, flags) + struct.pack(pack_pointer, start) + struct.pack(
            pack_pointer, end)
    data += header
    data += bytes(cursor - len(data))
    data += blobs
    code = bytes([0xC3]) * code_size
    segments = [(code_base, code, True), (data_base, bytes(data), False)]
    return Built(segments, header_address, image_base, pointer_size, placed)


def default_layout() -> Layout:
    return LAYOUTS[-1]


def sample_entries(sample: Sample) -> list:
    """Stack trace map entries for the sample program (targets inside the code segment)."""
    from nativeaot_method_map.core.metadata import MetadataReader

    md = MetadataReader(sample.blob, sample.layout)
    o = sample.offsets

    def token(kind, offset):
        return (int(kind) << sample.layout.token_shift) | offset

    return [
        dict(target=CODE_BASE + 0x10, owner=token(H.TypeDefinition, o["Box"]), name=md.method(o["m_get"]).name,
             signature=o["sig_get"]),
        dict(target=CODE_BASE + 0x20, owner=token(H.TypeSpecification, o["spec_box_int"]),
             name=md.method(o["m_convert"]).name, signature=o["sig_convert"], generic=o["method_args"]),
        dict(target=CODE_BASE + 0x30, owner=token(H.TypeDefinition, o["Inner"]), name=md.method(o["m_run"]).name,
             signature=o["sig_run"]),
        dict(target=CODE_BASE + 0x40, owner=token(H.TypeDefinition, o["Point"]), name=md.method(o["m_sum"]).name,
             signature=o["sig_sum"]),
        dict(target=CODE_BASE + 0x50, owner=token(H.TypeDefinition, o["Console"]),
             name=md.method(o["m_writeline"]).name, signature=o["sig_run"], hidden=True),
    ]


def sample_image(layout: Layout | None = None, entries=None, extra: dict | None = None, pointer_size: int = 8,
                 **kwargs) -> tuple[Built, Sample]:
    """The sample program as an image with an RTR header, metadata (313) and a stack trace map (327)."""
    layout = layout or default_layout()
    sample = sample_metadata(layout)
    chosen = sample_entries(sample) if entries is None else entries
    if pointer_size == 4:
        chosen = [dict(entry, target=entry["target"] - CODE_BASE + CODE_BASE_32) for entry in chosen]
    sections = {313: sample.blob, 327: lambda address: stack_trace_map(chosen, address, layout)}
    sections.update(extra or {})
    return build_image(layout.major, sections, pointer_size=pointer_size, **kwargs), sample


def core_image(built: Built):
    from nativeaot_method_map.core.image import Image, Segment

    return Image([Segment(start, data, executable) for start, data, executable in built.segments],
                 built.pointer_size, built.image_base)


__all__ = ["CODE_BASE", "DATA_BASE", "IMAGE_BASE", "H", "Built", "MetadataBuilder", "core_image",
           "sample_entries", "sample_image", "Ref", "Sample", "build_image", "default_layout", "enc_signed",
           "enc_unsigned", "fixups_table", "hashtable", "invoke_vertex", "layout_for", "sample_metadata",
           "stack_trace_map", "type_map_vertex"]
