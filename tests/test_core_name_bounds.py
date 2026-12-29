"""Bounds on the names one analysis keeps, shortened-list accounting, owner conflicts and nil owners."""

from __future__ import annotations

import json
import random

import pytest
from invoke_sample import invoke_image
from naot_builder import CODE_BASE, H, MetadataBuilder, Ref, build_image, core_image, sample_entries, \
    sample_image, sample_metadata, stack_trace_map

from nativeaot_method_map.core import budget, names, pipeline
from nativeaot_method_map.core.pipeline import analyze
from nativeaot_method_map.core.report import markdown, statistics, to_json
from nativeaot_method_map.core.rtr import layout_for


def _kept(result):
    return sum(len(method.symbol) + len(method.signature) for method in result.methods)


# the name budget
def test_name_budget_takes_until_the_limit_and_takes_nothing_past_it():
    meter = budget.NameBudget(10)
    meter.take(4)
    meter.take(6)
    assert meter.used == 10
    with pytest.raises(budget.NameLimitError) as caught:
        meter.take(1)
    assert meter.used == 10 and "limit of 10 characters" in str(caught.value)
    assert isinstance(caught.value, budget.WorkLimitError)
    assert budget.NameBudget().limit == budget.MAX_NAME_TOTAL_CHARS


def _long_name_image(entries_count, length=1000):
    """One type with a ``length``-character namespace, type name and method name, and ``entries_count``
    map entries at distinct addresses: every entry makes two names of about 2048 characters."""
    layout = layout_for(16)
    md = MetadataBuilder(layout, scopes=1)
    signature = md.method_signature([])
    method = md.method("M" * length, signature)
    namespace = Ref()
    big = md.type_definition(namespace, "T" * length, methods=[method])
    namespace.set(md.namespace_definition(None, "N" * length, [big], []))
    md.scope_definition("app", namespace.offset)
    name = md.string("M" * length)
    blob = md.finish()
    entries = [dict(target=CODE_BASE + 4 * index, owner=md.token(H.TypeDefinition, big), name=name,
                    signature=signature) for index in range(entries_count)]
    return build_image(16, {313: blob, 327: lambda a: stack_trace_map(entries, a, layout)},
                       code_size=max(0x1000, 4 * entries_count))


def test_long_cached_names_stop_at_the_total_character_limit(monkeypatch):
    """Regression: long cached names cost little work, so only the character limit bounds their memory."""
    monkeypatch.setattr(budget, "MAX_NAME_TOTAL_CHARS", 10 * 4096)
    result = analyze(core_image(_long_name_image(200)))
    assert result.ok and 0 < len(result.methods) <= 10
    assert _kept(result) <= 10 * 4096
    assert len(result.methods) + result.undecodable == result.entries == 200
    stop = [w for w in result.warnings if w.startswith("naming stopped at entry")]
    assert len(stop) == 1 and "limit of 40960 characters" in stop[0] and "remaining" in stop[0]


@pytest.mark.parametrize("seed", range(6))
def test_property_kept_names_never_pass_the_limit(monkeypatch, seed):
    """Property: for any limit, the names kept fit in it, every entry is named or counted, and a stop is
    always reported."""
    rng = random.Random(seed)
    images = [sample_image(layout_for(16))[0], invoke_image(layout_for(16))[0]]
    full = [analyze(core_image(built)) for built in images]
    for built, whole in zip(images, full):
        limit = rng.randrange(0, _kept(whole) + 2)
        monkeypatch.setattr(budget, "MAX_NAME_TOTAL_CHARS", limit)
        result = analyze(core_image(built))
        assert result.ok and _kept(result) <= limit
        stopped = any(w.startswith("naming stopped at entry") for w in result.warnings)
        assert stopped == (len(result.methods) < len(whole.methods))
        if whole.source == pipeline.SOURCE_STACK_TRACE:
            assert len(result.methods) + result.folded + result.undecodable + result.hidden_unnamed \
                + result.outside_code <= result.entries


def test_folded_names_per_address_are_capped_and_counted(monkeypatch):
    monkeypatch.setattr(budget, "MAX_ALIASES", 1)
    layout = layout_for(16)
    entries = sample_entries(sample_metadata(layout))
    entries.append(dict(entries[2], target=CODE_BASE + 0x10))  # Inner.Run onto Box.Get
    entries.append(dict(entries[3], target=CODE_BASE + 0x10))  # Point.Sum onto Box.Get: past the cap
    result = analyze(core_image(sample_image(layout, entries=entries)[0]))
    first = result.methods[0]
    assert first.aliases == ["Demo.App.Outer+Inner::Run"] and result.folded == 2 and result.aliases_dropped == 1
    assert any("1 names of methods folded onto an address" in w for w in result.warnings)
    assert statistics(result)["aliases_not_listed"] == 1
    assert "| Folded names not listed (per-address limit) | 1 |" in markdown(result)


# shortened lists are counted
def _function_pointer_parameters(count=3000, entries_count=3):
    layout = layout_for(16)
    md = MetadataBuilder(layout, scopes=1)
    function_pointer = md.function_pointer(md.method_signature([]))
    signature = md.method_signature([(H.FunctionPointerSignature, function_pointer)] * count)
    method = md.method("M", signature)
    namespace = Ref()
    owner = md.type_definition(namespace, "Fp", methods=[method])
    namespace.set(md.namespace_definition(None, "App", [owner], []))
    md.scope_definition("app", namespace.offset)
    name = md.string("M")
    blob = md.finish()
    entries = [dict(target=CODE_BASE + 16 * index, owner=md.token(H.TypeDefinition, owner), name=name,
                    signature=signature) for index in range(entries_count)]
    return build_image(16, {313: blob, 327: lambda a: stack_trace_map(entries, a, layout)}, code_size=0x1000)


def test_a_list_cut_by_work_counts_as_shortened():
    """Regression: 3000 function pointer parameters print as nothing, so the cut name stays under the
    length limit; it must still be counted and warned about."""
    result = analyze(core_image(_function_pointer_parameters()))
    assert result.ok and len(result.methods) == 3
    assert all(len(m.signature) < names.MAX_NAME_CHARS and m.signature.endswith(", ...)") for m in result.methods)
    assert result.truncated_names == 3
    assert any(w.startswith("3 names were longer than 2048 characters or held a parameter or generic argument list")
               for w in result.warnings)


def test_bounded_list_signals_every_cut(monkeypatch):
    monkeypatch.setattr(names, "MAX_NAME_CHARS", 20)
    cuts = []
    assert names.bounded_list(["abcdefghij"] * 5, str, ",", cut=lambda: cuts.append(1))[-1] == "..."
    assert names.bounded_list(["a"], str, ",", more=True, cut=lambda: cuts.append(2)) == ["a", "..."]
    assert names.bounded_list(["a", "b"], str, ",", cut=lambda: cuts.append(3)) == ["a", "b"]
    counter = [0]

    def render(_item):
        counter[0] += 50  # empty text after a long walk
        return ""

    parts = names.bounded_list(range(10), render, ",", steps=lambda: counter[0], cut=lambda: cuts.append(4))
    assert parts[-1] == "..." and cuts == [1, 2, 4]


def test_a_cut_generic_argument_prefix_counts_once_per_entry():
    """Only a prefix of a huge generic argument array is read: the entry is shortened exactly once."""
    layout = layout_for(16)
    md = MetadataBuilder(layout, scopes=1)
    signature = md.method_signature([])
    method = md.method("M", signature)
    namespace = Ref()
    owner = md.type_definition(namespace, "G", methods=[method])
    namespace.set(md.namespace_definition(None, "App", [owner], []))
    md.scope_definition("app", namespace.offset)
    target = md.string("")
    array = md._begin()
    md._u(5000)
    for _ in range(5000):
        md._u(md.raw_handle(H.ConstantStringValue, target))
    name = md.string("M")
    blob = md.finish()
    entries = [dict(target=CODE_BASE + 16 * index, owner=md.token(H.TypeDefinition, owner), name=name,
                    signature=signature, generic=array) for index in range(2)]
    built = build_image(16, {313: blob, 327: lambda a: stack_trace_map(entries, a, layout)}, code_size=0x1000)
    result = analyze(core_image(built))
    assert result.ok and len(result.methods) == 2 and result.truncated_names == 2
    assert all(len(m.symbol) < names.MAX_NAME_CHARS and m.symbol.endswith(",...>") for m in result.methods)


# nil owners and type map conflicts
def test_a_nil_owner_without_the_hidden_bit_is_undecodable_not_hidden():
    layout = layout_for(16)
    entries = sample_entries(sample_metadata(layout))
    entries.append(dict(target=CODE_BASE + 0x60, owner=0, hidden=True))
    entries.append(dict(target=CODE_BASE + 0x70, owner=0, hidden=False))
    result = analyze(core_image(sample_image(layout, entries=entries)[0]))
    assert result.ok and result.hidden_unnamed == 1 and result.undecodable == 1
    assert any(f"{CODE_BASE + 0x70:#x} has no owning type although it is not hidden" in w for w in result.warnings)


def test_a_type_map_owner_that_does_not_declare_the_method_marks_the_name_uncertain(monkeypatch):
    built, sample = invoke_image(layout_for(16))
    real = pipeline.parse_type_map
    tokens = {}

    def swapped(*args, **kwargs):
        mapping = real(*args, **kwargs)
        tokens.update(mapping)
        keys = sorted(mapping)
        if len(keys) >= 2:  # Box's owner now maps to Inner and Inner's to Box
            mapping[keys[0]], mapping[keys[1]] = mapping[keys[1]], mapping[keys[0]]
        return mapping

    monkeypatch.setattr(pipeline, "parse_type_map", swapped)
    result = analyze(core_image(built))
    assert result.ok and len(tokens) == 3
    by_symbol = {m.symbol: m for m in result.methods}
    get = by_symbol["Demo.App.Box`1::Get"]
    assert "declaring type uncertain (the type map (301) names a type that does not declare it)" in get.note
    assert result.owner_conflicts >= 1
    assert any("have a type map (301) owner that does not declare their method" in w for w in result.warnings)
    stats = json.loads(to_json(result))["statistics"]
    assert stats["owner_conflicts"] == result.owner_conflicts
    assert "type map owner does not declare them" in markdown(result)


def test_an_agreeing_type_map_adds_no_uncertainty():
    result = analyze(core_image(invoke_image(layout_for(16))[0]))
    assert result.owner_conflicts == 0 and not any("uncertain" in m.note for m in result.methods)
