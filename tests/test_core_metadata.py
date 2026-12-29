"""NativeFormat metadata: handle encodings per version and the record readers."""

from __future__ import annotations

import pytest
from naot_builder import H, MetadataBuilder, enc_unsigned, sample_metadata

from nativeaot_method_map.core import metadata as metadata_module
from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.metadata import NIL, Handle, HandleType, MetadataReader
from nativeaot_method_map.core.rtr import LAYOUTS, layout_for


def test_handle_type_values_match_the_runtime_enum():
    assert HandleType.ConstantStringValue == 0x1A and HandleType.MethodSignature == 0x2B
    assert HandleType.TypeDefinition == 0x3A and HandleType.TypeReference == 0x3D
    assert HandleType.TypeSpecification == 0x3E and HandleType.ScopeDefinition == 0x38
    assert NIL.is_nil and not Handle(HandleType.Method, 4).is_nil


@pytest.mark.parametrize("major,raw,expected", [
    (9, (0x1234 << 8) | 0x3A, (0x3A, 0x1234)),
    (10, (0x1234 << 8) | 0x3D, (0x3D, 0x1234)),
    (16, (0x1234 << 7) | 0x3A, (0x3A, 0x1234)),
])
def test_generic_handle_encoding_per_version(major, raw, expected):
    reader = MetadataReader(sample_metadata(layout_for(major)).blob, layout_for(major))
    assert tuple(reader.handle_from_value(raw)) == expected


@pytest.mark.parametrize("major,token,expected", [
    (9, (0x3A << 24) | 0x123456, (0x3A, 0x123456)),
    (16, (0x3A << 25) | 0x1123456, (0x3A, 0x1123456)),
    (16, -((1 << 32) - ((0x7F << 25) | 5)), (0x7F, 5)),  # a negative int32 token
])
def test_token_encoding_per_version(major, token, expected):
    reader = MetadataReader(sample_metadata(layout_for(major)).blob, layout_for(major))
    assert tuple(reader.handle_from_token(token)) == expected


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: str(layout.major))
def test_records_of_the_sample_program(layout):
    sample = sample_metadata(layout)
    md = MetadataReader(sample.blob, layout)
    o = sample.offsets
    scopes = md.scope_definitions()
    assert len(scopes) == 2
    app = md.scope_definition(scopes[0])
    assert md.string(app.name) == "aotapp" and app.version == (1, 0, 0, 0) and app.root_namespace
    box = md.type_definition(o["Box"])
    assert md.string(box.name) == "Box`1" and box.methods == (o["m_get"], o["m_convert"])
    assert box.generic_parameters == (o["T_param"],) and box.enclosing_type == 0
    assert md.string(md.generic_parameter_name(o["T_param"])) == "T"
    inner = md.type_definition(o["Inner"])
    assert inner.enclosing_type == o["Outer"] and md.type_definition(o["Outer"]).nested_types == (o["Inner"],)
    point = md.type_definition(o["Point"])
    assert point.base_type == Handle(HandleType.TypeReference, o["ValueType"])
    reference = md.type_reference(o["String"])
    assert md.string(reference.name) == "String" and reference.parent.kind == HandleType.NamespaceReference
    namespace = md.namespace_reference(reference.parent.offset)
    assert md.string(namespace.name) == "System" and namespace.parent.kind == HandleType.ScopeReference
    core = md.scope_reference(namespace.parent.offset)
    assert md.string(core.name) == "System.Private.CoreLib" and core.version == (8, 0, 0, 0)
    demo = md.namespace_definition(o["ns_demo"])
    assert md.string(demo.name) == "App" and demo.type_definitions == (o["Box"], o["Outer"], o["Point"])
    signature = md.method_signature(o["sig_convert"])
    assert signature.generic_parameter_count == 1 and len(signature.parameters) == 4
    assert signature.return_type.is_nil
    method = md.method(o["m_run"])
    assert md.string(method.name) == "Run" and method.flags & metadata_module.METHOD_STATIC
    assert method.signature == o["sig_run"] and md.method(o["m_convert"]).generic_parameters == (o["U_param"],)
    spec = md.type_specification(o["spec_box_int"])
    assert spec == Handle(HandleType.TypeInstantiationSignature, o["inst_box_int"])
    instantiation = md.type_instantiation(o["inst_box_int"])
    assert instantiation.generic_type == Handle(HandleType.TypeDefinition, o["Box"])
    assert instantiation.arguments == (Handle(HandleType.TypeReference, o["Int32"]),)
    strings = md.string_array(o["method_args"])
    assert [md.string(handle.offset) for handle in strings] == ["System.String"]
    assert md.string(0) == ""
    assert md.string(box.name) == "Box`1"  # cached


def test_signature_records():
    layout = layout_for(16)
    builder = MetadataBuilder(layout, scopes=0)
    int_ref = builder.type_reference(None, "Int32")
    array = builder.array((H.TypeReference, int_ref), 2)
    variable = builder.variable(-3)
    modified = builder.modified_type((H.TypeReference, int_ref), (H.TypeReference, int_ref), optional=True)
    pointer = builder.single((H.TypeReference, int_ref))
    md = MetadataReader(builder.finish(), layout)
    assert md.array_signature(array) == (Handle(HandleType.TypeReference, int_ref), 2)
    assert md.variable_number(variable) == -3
    assert md.modified_type(modified) == Handle(HandleType.TypeReference, int_ref)
    assert md.single_handle(pointer, "pointer") == Handle(HandleType.TypeReference, int_ref)


def test_reader_rejects_bad_blobs():
    layout = layout_for(16)
    with pytest.raises(ParseError):
        MetadataReader(b"\x00" * 8, layout)
    with pytest.raises(ParseError):
        MetadataReader(b"\xfd\xdf\xad", layout)
    md = MetadataReader(sample_metadata(layout).blob, layout)
    for call in (lambda: md.type_definition(0), lambda: md.method(1 << 24), lambda: md.type_reference(-1)):
        with pytest.raises(ParseError):
            call()


def test_collection_bounds():
    layout = layout_for(16)
    builder = MetadataBuilder(layout, scopes=0)
    offset = len(builder.buf)
    builder.buf += enc_unsigned(0x0FFFFFF0)  # an enormous count in the 4-byte form
    md = MetadataReader(builder.finish(), layout)
    with pytest.raises(ParseError):
        md.string_array(offset)


def test_collection_limit(monkeypatch):
    monkeypatch.setattr(metadata_module, "MAX_COLLECTION", 0)
    sample = sample_metadata(layout_for(16))
    with pytest.raises(ParseError):
        MetadataReader(sample.blob, layout_for(16)).scope_definitions()


def test_header_readers_skip_the_member_collections():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    o = sample.offsets
    md = MetadataReader(sample.blob, layout)
    for name in ("Box", "Inner", "Outer", "Point", "Console"):
        full = md.type_definition(o[name])
        header = md.type_header(o[name])
        assert (header.flags, header.base_type, header.namespace, header.name, header.enclosing_type) == (
            full.flags, full.base_type, full.namespace, full.name, full.enclosing_type)
        assert md.type_generic_parameters(o[name]) == full.generic_parameters
    namespace = md.namespace_definition(o["ns_demo"])
    header = md.namespace_header(o["ns_demo"])
    assert (header.parent, header.name) == (namespace.parent, namespace.name)
    with pytest.raises(ParseError):
        md.type_header(0)
    with pytest.raises(ParseError):
        md.namespace_header(len(sample.blob))


def test_records_needed_for_names_are_cached_and_charged():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    o = sample.offsets
    md = MetadataReader(sample.blob, layout)
    before = md.meter.used
    first = (md.type_header(o["Box"]), md.type_generic_parameters(o["Box"]), md.namespace_header(o["ns_demo"]),
             md.method(o["m_convert"]), md.method_signature(o["sig_convert"]),
             md.type_instantiation(o["inst_box_int"]))
    charged = md.meter.used
    assert charged > before
    second = (md.type_header(o["Box"]), md.type_generic_parameters(o["Box"]), md.namespace_header(o["ns_demo"]),
              md.method(o["m_convert"]), md.method_signature(o["sig_convert"]),
              md.type_instantiation(o["inst_box_int"]))
    assert all(a is b for a, b in zip(first, second)) and md.meter.used == charged


def test_prefix_readers_stop_at_the_limit():
    layout = layout_for(16)
    builder = MetadataBuilder(layout, scopes=0)
    array = builder.string_array([f"S{index}" for index in range(50)])
    int_ref = (H.TypeReference, builder.type_reference(None, "Int32"))
    signature = builder.method_signature([int_ref] * 40)
    md = MetadataReader(builder.finish(), layout)
    handles, count = md.string_array_prefix(array, 7)
    assert count == 50 and len(handles) == 7 and handles == md.string_array(array)[:7]
    assert md.string_array_prefix(array, 500)[0] == md.string_array(array)
    assert md.string_array_prefix(array, -1) == ((), 50)
    short = md.method_signature(signature, 3)
    full = md.method_signature(signature)
    assert short.parameter_count == full.parameter_count == 40
    assert short.parameters == full.parameters[:3] and len(full.parameters) == 40
