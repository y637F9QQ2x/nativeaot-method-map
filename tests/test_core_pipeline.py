"""End-to-end analysis over synthetic images, for every supported RTR version."""

from __future__ import annotations

import struct

import pytest
from invoke_sample import invoke_image
from naot_builder import (CODE_BASE, DATA_BASE, H, build_image, core_image, sample_entries, sample_image,
                          sample_metadata, stack_trace_map)

from nativeaot_method_map.core import pipeline
from nativeaot_method_map.core.image import Image, Segment
from nativeaot_method_map.core.metadata import MetadataReader
from nativeaot_method_map.core.pipeline import AnalysisOptions, analyze
from nativeaot_method_map.core.rtr import LAYOUTS, layout_for

EXPECTED = [
    (CODE_BASE + 0x10, "Demo.App.Box`1::Get", "Demo.App.Box`1.Get()", False, False),
    (CODE_BASE + 0x20, "Demo.App.Box`1::Convert<System.String>",
     "Demo.App.Box`1.Convert[System.String](Int32[], Int32&, Int32*, System.String)", False, False),
    (CODE_BASE + 0x30, "Demo.App.Outer+Inner::Run", "Demo.App.Outer.Inner.Run(String)", False, False),
    (CODE_BASE + 0x40, "Demo.App.Point::Sum", "Demo.App.Point.Sum()", False, False),
    (CODE_BASE + 0x50, "System.Console::WriteLine", "System.Console.WriteLine(String)", True, True),
]


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: str(layout.major))
def test_stack_trace_names(layout):
    built, _ = sample_image(layout)
    result = analyze(core_image(built))
    assert result.ok and result.source == "stacktrace" and result.header.major == layout.major
    got = [(m.address, m.symbol, m.signature, m.framework, m.hidden) for m in result.methods]
    assert got == EXPECTED
    assert [m.assembly for m in result.methods] == ["aotapp"] * 4 + ["System.Console"]
    assert result.entries == 5 and result.undecodable == result.outside_code == result.folded == 0
    assert result.message == "5 method entry points named from the stacktrace data."


def test_32_bit_image():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    entries = sample_entries(sample)
    for entry in entries:
        entry["target"] = entry["target"] - CODE_BASE + 0x401000
    built = build_image(16, {313: sample.blob, 327: lambda a: stack_trace_map(entries, a, layout)}, pointer_size=4)
    result = analyze(core_image(built))
    assert result.ok and [m.address for m in result.methods] == [0x401010, 0x401020, 0x401030, 0x401040, 0x401050]


def test_folded_outside_and_hidden_entries():
    layout = layout_for(10)
    sample = sample_metadata(layout)
    entries = sample_entries(sample)
    entries.append(dict(entries[2], target=CODE_BASE + 0x10))  # Inner.Run folded onto Box.Get
    entries.append(dict(entries[0], target=CODE_BASE + 0x10))  # the same name again: not an alias
    entries.append(dict(entries[0], target=DATA_BASE))  # not code
    entries.append(dict(target=CODE_BASE + 0x60, owner=0, hidden=True))  # hidden, no metadata
    built, _ = sample_image(layout, entries=entries)
    result = analyze(core_image(built))
    first = result.methods[0]
    assert first.symbol == "Demo.App.Box`1::Get" and first.aliases == ["Demo.App.Outer+Inner::Run"]
    assert result.folded == 1 and result.outside_code == 1 and result.hidden_unnamed == 1


def test_undecodable_entries_are_counted_and_warned():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    good = sample_entries(sample)[:1]
    bad = [dict(target=CODE_BASE + 0x100 + index, owner=(int(H.Method) << 25) | 4, name=0) for index in range(7)]
    built, _ = sample_image(layout, entries=good + bad)
    result = analyze(core_image(built))
    assert result.ok and len(result.methods) == 1 and result.undecodable == 7
    assert len([w for w in result.warnings if "could not be named" in w]) == 5


def test_thumb_bit_is_cleared_on_request():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    entries = sample_entries(sample)
    for entry in entries:
        entry["target"] += 1
    built, _ = sample_image(layout, entries=entries)
    plain = analyze(core_image(built))
    thumb = analyze(core_image(built), AnalysisOptions(clear_thumb_bit=True))
    assert [m.address for m in plain.methods] == [address + 1 for address, *_ in EXPECTED]
    assert [m.address for m in thumb.methods] == [address for address, *_ in EXPECTED]


def test_truncated_names_are_counted(monkeypatch):
    from nativeaot_method_map.core import names

    monkeypatch.setattr(pipeline, "clip", lambda text: (text[:20], len(text) > 20))
    monkeypatch.setattr(names, "MAX_NAME_CHARS", 10_000)
    built, _ = sample_image(layout_for(16))
    result = analyze(core_image(built))
    assert result.truncated_names == 3  # Box.Get and Point.Sum fit in 20 characters


@pytest.mark.parametrize("layout", LAYOUTS, ids=lambda layout: str(layout.major))
def test_invoke_map_fallback(layout):
    built, _ = invoke_image(layout)
    result = analyze(core_image(built))
    assert result.ok and result.source == "invokemap"
    got = [(m.address, m.symbol, m.note) for m in result.methods]
    assert got == [
        (CODE_BASE + 0x100, "Demo.App.Box`1::Get", "partial: from the reflection InvokeMap"),
        (CODE_BASE + 0x110, "Demo.App.Outer+Inner::Sum", "partial: from the reflection InvokeMap"),
        (CODE_BASE + 0x120, "Demo.App.Point::Sum",
         "partial: from the reflection InvokeMap; the entry point may be an unboxing stub"),
        (CODE_BASE + 0x130, "Demo.App.Box`1::Convert<U>",
         "partial: from the reflection InvokeMap; generic method"),
    ]
    assert result.methods[3].signature == "Demo.App.Box`1.Convert[U](T[], Int32&, Int32*, U)"
    assert result.ambiguous == 2 and result.outside_code == 1 and result.invoke_without_entrypoint == 1
    assert result.virtual_invoke_entries == 2
    assert any("InvokeMap" in warning for warning in result.warnings)


def test_invoke_map_without_type_map_uses_unique_declarations():
    built, _ = invoke_image(layout_for(16), with_type_map=False, empty_stack_trace=False, virtual=False)
    result = analyze(core_image(built))
    assert [m.symbol for m in result.methods] == ["Demo.App.Box`1::Get", "Demo.App.Box`1::Convert<U>"]
    assert result.ambiguous == 4 and result.virtual_invoke_entries is None


def test_invoke_map_fallback_can_be_turned_off():
    built, _ = invoke_image(layout_for(16))
    result = analyze(core_image(built), AnalysisOptions(use_invoke_map=False))
    assert result.status == pipeline.STATUS_NO_MAP and "turned off" in result.message and not result.methods


def test_status_without_header():
    result = analyze(Image([Segment(0x1000, b"\x00" * 64, False)], 8, 0x1000))
    assert result.status == pipeline.STATUS_NO_HEADER and not result.ok and result.header is None


def test_unsupported_version_fails_closed():
    built, _ = sample_image(layout_for(16))
    data = bytearray(built.segments[1][1])
    offset = built.header_address - DATA_BASE
    data[offset + 4:offset + 6] = struct.pack("<H", 17)
    image = Image([Segment(CODE_BASE, built.segments[0][1], True), Segment(DATA_BASE, bytes(data))], 8,
                  built.image_base)
    result = analyze(image)
    assert result.status == pipeline.STATUS_UNSUPPORTED and not result.methods
    assert "17.0" in result.message and "16 (.NET 10)" in result.message


def test_missing_sections():
    no_metadata = build_image(16, {327: struct.pack("<i", 0)})
    assert analyze(core_image(no_metadata)).status == pipeline.STATUS_NO_MAP
    layout = layout_for(16)
    only_metadata = build_image(16, {313: sample_metadata(layout).blob})
    result = analyze(core_image(only_metadata))
    assert result.status == pipeline.STATUS_NO_MAP and "neither" in result.message


def test_malformed_data_yields_an_error_status():
    layout = layout_for(16)
    sample = sample_metadata(layout)
    built = build_image(16, {313: sample.blob, 327: struct.pack("<i", 1) + b"\x40" + bytes(4)})
    result = analyze(core_image(built))
    assert result.status == pipeline.STATUS_ERROR and "unknown stack trace command" in result.message
    assert result.methods == []
    broken_metadata = build_image(16, {313: b"\x00" * 8, 327: struct.pack("<i", 0)})
    assert analyze(core_image(broken_metadata)).status == pipeline.STATUS_ERROR


def test_header_in_an_executable_segment_and_multiple_headers():
    built, _ = sample_image(layout_for(16))
    code, data = built.segments
    image = Image([Segment(code[0], code[1], True), Segment(data[0], data[1], True)], 8, built.image_base)
    assert analyze(image).ok
    assert analyze(image, AnalysisOptions(scan_executable=False)).status == pipeline.STATUS_NO_HEADER
    copy = Segment(DATA_BASE + 0x100000, data[1][built.header_address - DATA_BASE:], False)
    two = Image([Segment(code[0], code[1], True), Segment(data[0], data[1]), copy], 8, built.image_base)
    result = analyze(two)
    assert result.ok and result.headers_found == 2 and any("2 valid RTR headers" in w for w in result.warnings)


def test_truncated_scan_is_reported(monkeypatch):
    from nativeaot_method_map.core import rtr

    monkeypatch.setattr(rtr, "MAX_CANDIDATES", 1)
    built, _ = sample_image(layout_for(16), padding=b"RTR\x00" + bytes(12))
    result = analyze(core_image(built))
    assert result.status == pipeline.STATUS_NO_HEADER
    assert any("at least" in warning for warning in result.warnings)


def test_check_callback_can_cancel():
    built, _ = sample_image(layout_for(16))

    class Stop(Exception):
        pass

    def check(message):
        if message.startswith("naming"):
            raise Stop

    with pytest.raises(Stop):
        analyze(core_image(built), check=check)


def test_declaring_type_index_limit(monkeypatch):
    monkeypatch.setattr(pipeline, "MAX_INDEXED_RECORDS", 2)
    built, _ = invoke_image(layout_for(16))
    assert analyze(core_image(built)).status == pipeline.STATUS_ERROR
    monkeypatch.setattr(pipeline, "MAX_INDEXED_RECORDS", 5)
    assert analyze(core_image(built)).status == pipeline.STATUS_ERROR


def test_unreadable_virtual_invoke_map_is_only_a_warning():
    layout = layout_for(16)
    built, _ = sample_image(layout, extra={307: b"\x03"})
    result = analyze(core_image(built))
    assert result.ok and result.virtual_invoke_entries is None
    assert any("virtual invoke map (307) could not be read" in warning for warning in result.warnings)


def test_metadata_reader_sees_the_sample():
    layout = layout_for(16)
    assert MetadataReader(sample_metadata(layout).blob, layout).scope_definitions()


# bounded work (regressions for unbounded generic lists and re-decoded records)
from naot_builder import MetadataBuilder, Ref  # noqa: E402

from nativeaot_method_map.core import budget, names  # noqa: E402
from nativeaot_method_map.core import metadata as metadata_module  # noqa: E402
from nativeaot_method_map.core.errors import ParseError  # noqa: E402
from nativeaot_method_map.core.metadata import NIL, MethodSignature  # noqa: E402


def _one_type_image(layout, entries_for, methods=1, types=1, generic=None, code_size=0x10000):
    """A namespace App with ``types`` types (the first has ``methods`` method entries) and map entries."""
    md = MetadataBuilder(layout, scopes=1)
    signature = md.method_signature([])
    method = md.method("M", signature)
    namespace = Ref()
    big = md.type_definition(namespace, "Big", methods=[method] * methods)
    others = [md.type_definition(namespace, f"T{index}", methods=[method]) for index in range(types - 1)]
    namespace.set(md.namespace_definition(None, "App", [big] + others, []))
    md.scope_definition("app", namespace.offset)
    generic_offset = generic(md) if generic else 0
    blob = md.finish()
    name = md.string("M")
    entries = entries_for(md.token(H.TypeDefinition, big), [md.token(H.TypeDefinition, o) for o in others], name,
                          signature, generic_offset)
    return build_image(layout.major, {313: blob, 327: lambda a: stack_trace_map(entries, a, layout)},
                       code_size=code_size)


def _string_array(text, count):
    def make(md):
        target = md.string(text)
        offset = md._begin()
        md._u(count)
        for _ in range(count):
            md._u(md.raw_handle(H.ConstantStringValue, target))
        return offset
    return make


@pytest.mark.parametrize("text", ["A" * 5000, "A"])
def test_huge_generic_argument_lists_are_read_only_as_far_as_a_name_needs(monkeypatch, text):
    layout = layout_for(16)
    count = 20_000
    built = _one_type_image(layout, lambda big, _others, name, signature, generic: [
        dict(target=CODE_BASE + 16 * index, owner=big, name=name, signature=signature, generic=generic)
        for index in range(3)], generic=_string_array(text, count))
    decoded = []
    original = metadata_module.MetadataReader._handle

    def counting(self, offset):
        decoded.append(offset)
        return original(self, offset)

    monkeypatch.setattr(metadata_module.MetadataReader, "_handle", counting)
    result = analyze(core_image(built))
    assert result.ok and len(result.methods) == 3 and result.truncated_names == 3 and result.undecodable == 0
    assert len(decoded) < 3 * (names.list_limit() + 16)  # never the whole 20000-handle array
    for method in result.methods:
        assert len(method.symbol) <= names.MAX_NAME_CHARS and method.symbol.endswith("...")
        assert len(method.signature) <= names.MAX_NAME_CHARS


def test_entries_of_one_type_decode_its_records_once(monkeypatch):
    layout = layout_for(16)
    built = _one_type_image(layout, lambda big, others, name, signature, _generic: [
        dict(target=CODE_BASE + 16 * index, owner=big if index % 2 else others[index % len(others)], name=name,
             signature=signature) for index in range(400)], methods=3000, types=300)
    calls = {"skip": 0, "type": 0, "namespace": 0}
    reader = metadata_module.MetadataReader
    skip, full_type, full_namespace = reader._skip_collection, reader.type_definition, reader.namespace_definition

    def counted(key, function):
        def wrapper(self, *args):
            calls[key] += 1
            return function(self, *args)
        return wrapper

    monkeypatch.setattr(reader, "_skip_collection", counted("skip", skip))
    monkeypatch.setattr(reader, "type_definition", counted("type", full_type))
    monkeypatch.setattr(reader, "namespace_definition", counted("namespace", full_namespace))
    result = analyze(core_image(built))
    assert result.ok and result.entries == 400 and result.undecodable == 0
    assert {m.symbol for m in result.methods} >= {"App.Big::M", "App.T0::M"}
    # Each type named here is scanned for its generic parameters once (5 skipped collections each);
    # the full type and namespace records (methods, type lists) are never decoded for naming.
    named_types = 1 + len({index % 299 for index in range(0, 400, 2)})
    assert named_types == 201 and calls == {"skip": 5 * named_types, "type": 0, "namespace": 0}


def test_cancellation_is_polled_by_work_inside_entries(monkeypatch):
    monkeypatch.setattr(budget, "POLL_UNITS", 8)
    built, _ = sample_image(layout_for(16))
    seen = []
    result = analyze(core_image(built), check=seen.append)
    assert result.ok
    naming = [message for message in seen if message.startswith("naming methods")]
    assert naming.count("naming methods (0 of 5)") > 1  # far more polls than the one per 4096 entries


def test_analysis_work_limit_keeps_named_entries_and_reports_the_rest(monkeypatch):
    monkeypatch.setattr(budget, "UNITS_PER_BYTE", 0)
    built, _ = sample_image(layout_for(16))
    monkeypatch.setattr(budget, "BASE_UNITS", 1)
    nothing = analyze(core_image(built))
    assert nothing.ok and nothing.methods == [] and nothing.undecodable == 5
    assert any("naming stopped at entry 0 of 5" in warning for warning in nothing.warnings)
    partial = None
    for limit in range(2, 4000):
        monkeypatch.setattr(budget, "BASE_UNITS", limit)
        result = analyze(core_image(built))
        assert result.ok and len(result.methods) + result.undecodable == 5
        if 0 < len(result.methods) < 5:
            partial = result
            break
    assert partial is not None
    assert any("the remaining" in warning and "work allowance" in warning for warning in partial.warnings)


def test_invoke_map_work_limits(monkeypatch):
    built, _ = invoke_image(layout_for(16))
    monkeypatch.setattr(budget, "UNITS_PER_BYTE", 0)
    monkeypatch.setattr(budget, "BASE_UNITS", 1)
    result = analyze(core_image(built))  # indexing the declaring types runs out first
    assert result.status == pipeline.STATUS_ERROR and "work allowance" in result.message
    stopped = None
    for limit in range(2, 20000):
        monkeypatch.setattr(budget, "BASE_UNITS", limit)
        result = analyze(core_image(built))
        if result.ok and any("naming stopped" in warning for warning in result.warnings):
            stopped = result
            break
    assert stopped is not None and len(stopped.methods) < 4


def test_entry_work_limit_skips_only_the_heavy_entries(monkeypatch):
    monkeypatch.setattr(budget, "MAX_ENTRY_UNITS", 1000)
    layout = layout_for(16)
    built = _one_type_image(layout, lambda big, others, name, signature, _generic: [
        dict(target=CODE_BASE + 16 * index, owner=big if index < 2 else others[0], name=name, signature=signature)
        for index in range(4)], methods=5000, types=2)
    result = analyze(core_image(built))
    assert result.ok and result.undecodable == 2 and [m.symbol for m in result.methods] == ["App.T0::M"] * 2
    assert sum("work units" in warning for warning in result.warnings) == 2


READER_CALLS = ("type_header", "type_generic_parameters", "namespace_header", "namespace_reference",
                "type_reference", "type_specification", "type_instantiation", "string", "string_array_prefix",
                "method_signature", "method", "single_handle", "variable_number", "scope_definition",
                "scope_reference", "generic_parameter_name", "type_definition", "namespace_definition",
                "scope_definitions", "modified_type", "array_signature")
EMPTY = {"string": "", "string_array_prefix": ((), 0), "type_generic_parameters": (),
         "method_signature": MethodSignature(0, 0, NIL, (), 0)}


def _images():
    return [sample_image(layout_for(16))[0], invoke_image(layout_for(16))[0]]


def _assert_invariants(result):
    assert result.status in (pipeline.STATUS_OK, pipeline.STATUS_ERROR)
    if not result.ok:
        assert result.methods == []
        return
    accounted = (len(result.methods) + result.folded + result.undecodable + result.outside_code
                 + result.hidden_unnamed + result.ambiguous)
    assert accounted <= result.entries + result.folded
    for method in result.methods:
        assert len(method.symbol) <= names.MAX_NAME_CHARS and len(method.signature) <= names.MAX_NAME_CHARS


@pytest.mark.parametrize("call", READER_CALLS)
@pytest.mark.parametrize("error", [ParseError, budget.WorkLimitError, budget.EntryLimitError])
def test_fault_injection_every_reader_call_fails_cleanly(monkeypatch, call, error):
    def fail(self, *args, **kwargs):
        raise error(f"injected failure in {call}")

    images = _images()
    monkeypatch.setattr(metadata_module.MetadataReader, call, fail)
    for built in images:
        _assert_invariants(analyze(core_image(built)))


@pytest.mark.parametrize("call", sorted(EMPTY))
def test_fault_injection_empty_reader_results(monkeypatch, call):
    images = _images()
    monkeypatch.setattr(metadata_module.MetadataReader, call, lambda self, *args, **kwargs: EMPTY[call])
    for built in images:
        result = analyze(core_image(built))
        assert result.ok
        _assert_invariants(result)


def test_declaring_types_lists_each_owner_once():
    layout = layout_for(16)
    md = MetadataBuilder(layout, scopes=1)
    method = md.method("M", md.method_signature([]))
    other = md.method("N", md.method_signature([]))
    namespace = Ref()
    twice = md.type_definition(namespace, "Twice", methods=[method, method, other])
    shared = md.type_definition(namespace, "Shared", methods=[method])
    namespace.set(md.namespace_definition(None, "App", [twice, shared, twice], [namespace]))  # a self-listed namespace
    md.scope_definition("app", namespace.offset)
    reader = MetadataReader(md.finish(), layout)
    declaring = pipeline._declaring_types(reader, lambda _message: None)
    assert sorted(declaring[method]) == sorted([twice, shared]) and declaring[other] == [twice]


def _empty_name_image(entries_count):
    """Every entry has 3000 parameters that each walk 60 modifiers to a function pointer, which prints as
    nothing; such entries used to cost about 100k work units each."""
    layout = layout_for(16)
    md = MetadataBuilder(layout, scopes=1)
    generic = md.generic_parameter(0, "T")
    function_pointer = md.function_pointer(md.method_signature([]))
    head = (H.TypeVariableSignature, md.variable(0))
    for _ in range(60):
        head = (H.ModifiedType, md.modified_type(None, head))
    signature = md.method_signature([head] * 3000)
    namespace = Ref()
    box = md.type_definition(namespace, "Box`1", generic_parameters=[generic])
    namespace.set(md.namespace_definition(None, "App", [box], []))
    md.scope_definition("app", namespace.offset)
    instance = md.type_instantiation((H.TypeDefinition, box), [(H.FunctionPointerSignature, function_pointer)])
    owner = md.type_specification((H.TypeInstantiationSignature, instance))
    name = md.string("M")
    blob = md.finish()
    entries = [dict(target=CODE_BASE + 16 * index, owner=md.token(H.TypeSpecification, owner), name=name,
                    signature=signature) for index in range(entries_count)]
    return build_image(layout.major, {313: blob, 327: lambda a: stack_trace_map(entries, a, layout)},
                       code_size=0x1000)


def test_crafted_entries_cost_a_bounded_amount_of_work(monkeypatch):
    meters = []
    original = budget.WorkMeter.for_input.__func__

    def spy(cls, size, check=None):
        meters.append(original(cls, size, check))
        return meters[-1]

    monkeypatch.setattr(budget.WorkMeter, "for_input", classmethod(spy))
    result = analyze(core_image(_empty_name_image(8)))
    assert result.ok and len(result.methods) == 8 and result.undecodable == 0
    assert result.methods[0].signature.endswith(", ...)")
    per_entry = meters[0].used / 8
    assert per_entry <= 4 * names.MAX_NAME_CHARS


def test_the_total_allowance_stops_crafted_input_early(monkeypatch):
    monkeypatch.setattr(budget, "BASE_UNITS", 20_000)
    result = analyze(core_image(_empty_name_image(40)))
    assert result.ok and 0 < result.undecodable < 40
    assert any("naming stopped at entry" in warning for warning in result.warnings)


# review fixes: entry caps, shortened-name warning, empty 327, bounded header scan
def test_entry_cap_warns_with_the_declared_count(monkeypatch):
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 3)
    built, _ = sample_image(layout_for(16))
    result = analyze(core_image(built))
    assert result.ok and result.entries == 3 and len(result.methods) == 3
    assert any("declares 5 entries" in w and "only the first 3" in w and "other 2" in w for w in result.warnings)


def test_invoke_map_entry_cap_warns(monkeypatch):
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 2)
    built, _ = invoke_image(layout_for(16))
    result = analyze(core_image(built))
    assert result.ok and result.source == "invokemap" and result.entries == 2
    assert any("invoke map (306) holds at least 3 entries" in w for w in result.warnings)
    assert any("type map (301)" in w for w in result.warnings)


def test_entry_count_never_exceeds_the_cap(monkeypatch):
    """Property: for any cap, entries and methods stay within it and a capped map is always reported."""
    built, _ = sample_image(layout_for(16))
    for cap in range(1, 8):
        monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", cap)
        result = analyze(core_image(built))
        assert result.ok and result.entries == min(cap, 5) and len(result.methods) <= cap
        assert any("entry limit" in w for w in result.warnings) == (cap < 5)


def test_shortened_names_are_warned(monkeypatch):
    built, _ = sample_image(layout_for(16))
    assert not any("names were longer than" in w for w in analyze(core_image(built)).warnings)
    monkeypatch.setattr(pipeline, "clip", lambda text: (text[:20], len(text) > 20))
    result = analyze(core_image(built))
    assert result.truncated_names == 3
    assert any(w.startswith("3 names were longer than 2048 characters") for w in result.warnings)


def test_zero_length_stack_trace_section_falls_back_to_the_invoke_map():
    built, _ = invoke_image(layout_for(16), stack_trace=b"")
    result = analyze(core_image(built))
    assert result.ok and result.source == "invokemap", result.message
    assert result.header.row(327).size == 0 and len(result.methods) == 4


def test_unaligned_signature_flood_stays_cancellable():
    class Stop(Exception):
        pass

    image = Image([Segment(0x140001000, (b"x" + b"RTR\x00" * (1 << 18))[:1 << 20], False)], 8, 0x140000000)
    polls = []

    def check(message):
        polls.append(message)
        if len(polls) > 4:
            raise Stop

    with pytest.raises(Stop):
        analyze(image, check=check)
    assert polls and all(message.startswith("scanning") for message in polls)
