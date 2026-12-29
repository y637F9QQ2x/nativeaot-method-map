"""Core fixes of the 2026-12-29 remediation: hashtable polling, per-record degradation, lower bounds."""

from __future__ import annotations

import json

import pytest
from invoke_sample import invoke_image
from naot_builder import core_image, sample_image

from nativeaot_method_map.core import budget, metadata as metadata_module, nativeformat, pipeline
from nativeaot_method_map.core.budget import WorkLimitError
from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.invokemap import count_hashtable_entries
from nativeaot_method_map.core.nativeformat import NativeHashtable, NativeReader
from nativeaot_method_map.core.pipeline import analyze
from nativeaot_method_map.core.report import markdown, statistics, to_dict, to_json
from nativeaot_method_map.core.rtr import layout_for


class Stop(Exception):
    pass


def _empty_buckets(shift: int) -> bytes:
    """A hashtable with ``1 << shift`` buckets and no entries (one-byte bucket bounds, all zero)."""
    blob = bytearray(1 + (1 << shift) + 1)
    blob[0] = shift << 2
    return bytes(blob)


# hashtable walks poll over empty buckets
def test_empty_buckets_are_polled(monkeypatch):
    monkeypatch.setattr(nativeformat, "POLL_BUCKETS", 16)
    calls = []
    table = NativeHashtable(NativeReader(_empty_buckets(10)), 0)
    assert list(table.entries(calls.append)) == []
    assert len(calls) == (1 << 10) // 16  # one poll per POLL_BUCKETS buckets, though nothing was yielded


def test_empty_bucket_walk_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(nativeformat, "POLL_BUCKETS", 16)
    seen = []

    def check(message):
        seen.append(message)
        if len(seen) == 3:
            raise Stop

    with pytest.raises(Stop):
        list(NativeHashtable(NativeReader(_empty_buckets(12)), 0).entries(check))
    assert len(seen) == 3 and "bucket 32 of 4096" in seen[-1]


@pytest.mark.parametrize("shift", range(0, 9))
def test_poll_count_is_linear_in_buckets(monkeypatch, shift):
    """Property: the number of polls is exactly ceil(buckets / POLL_BUCKETS) for any table size."""
    monkeypatch.setattr(nativeformat, "POLL_BUCKETS", 7)
    calls = []
    list(NativeHashtable(NativeReader(_empty_buckets(shift)), 0).entries(calls.append))
    assert len(calls) == -(-(1 << shift) // 7)


def test_virtual_invoke_count_is_capped_and_reported(monkeypatch):
    built, _ = invoke_image(layout_for(16))
    virtual = core_image(built)
    full = analyze(virtual)
    assert full.virtual_invoke_entries == 2
    assert not any("virtual invoke map (307) holds at least" in w for w in full.warnings)
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 1)
    warnings: list[str] = []
    blob = _section(built, 307)
    assert count_hashtable_entries(blob, None, warnings) == 1
    assert warnings and "holds at least 2 entries" in warnings[0] and "lower bound" in warnings[0]
    assert count_hashtable_entries(blob) == 1  # no list given: the count is still capped


def test_virtual_invoke_count_polls_the_callback():
    built, _ = invoke_image(layout_for(16))
    calls = []
    count_hashtable_entries(_section(built, 307), calls.append)
    assert calls  # the walk polled at least once


def _section(built, section_id):
    result = analyze(core_image(built))
    row = result.header.row(section_id)
    image = core_image(built)
    return bytes(image.view(row.start, row.end - row.start))


def test_invoke_map_walk_polls_the_callback_over_buckets(monkeypatch):
    monkeypatch.setattr(nativeformat, "POLL_BUCKETS", 1)
    built, _ = invoke_image(layout_for(16))
    messages = []
    result = analyze(core_image(built), check=messages.append)
    assert result.ok and any(message.startswith("reading a hashtable") for message in messages)


# one malformed metadata record is skipped while indexing declaring types
def _fail_once(monkeypatch, name, error=ParseError):
    original = getattr(metadata_module.MetadataReader, name)
    failed = []

    def wrapper(self, *args):
        if not failed:
            failed.append(args)
            raise error(f"injected failure in {name}")
        return original(self, *args)

    monkeypatch.setattr(metadata_module.MetadataReader, name, wrapper)
    return failed


@pytest.mark.parametrize("name", ["scope_definitions", "scope_definition", "namespace_definition",
                                  "type_definition"])
def test_one_bad_record_does_not_end_the_invoke_map_fallback(monkeypatch, name):
    built, _ = invoke_image(layout_for(16))
    baseline = analyze(core_image(built))
    assert baseline.ok and baseline.source == "invokemap"
    failed = _fail_once(monkeypatch, name)
    result = analyze(core_image(built))
    assert failed, name
    assert result.ok and result.source == "invokemap", result.message
    warning = [w for w in result.warnings if "metadata records could not be read while indexing" in w]
    assert len(warning) == 1 and warning[0].startswith("at least 1 ") and f"injected failure in {name}" in warning[0]
    # A sole indexed owner may now be a guess: such names are marked, never presented as a definite fact.
    certain = {m.address: m.symbol for m in baseline.methods}
    for method in result.methods:
        if "declaring type uncertain" not in method.note:
            assert certain.get(method.address) == method.symbol, method


def test_work_limit_while_indexing_still_stops_the_analysis(monkeypatch):
    built, _ = invoke_image(layout_for(16))
    _fail_once(monkeypatch, "type_definition", WorkLimitError)
    result = analyze(core_image(built))
    assert result.status == pipeline.STATUS_ERROR and "injected failure" in result.message


def test_skipped_records_report_only_when_something_was_skipped():
    skipped = pipeline._SkippedRecords()
    warnings: list[str] = []
    skipped.report(warnings)
    skipped.report(None)
    assert warnings == []
    assert skipped.read("x", 4, lambda offset: offset * 2) == 8
    assert skipped.read("x", 5, lambda offset: (_ for _ in ()).throw(ParseError("bad"))) is None
    assert skipped.read("y", 6, lambda offset: (_ for _ in ()).throw(ParseError("worse"))) is None
    skipped.report(warnings)
    skipped.report(None)
    assert len(warnings) == 1 and "at least 2 metadata records" in warnings[0] and "x at metadata offset 0x5" in warnings[0]


# a capped map is a lower bound in the statistics, the report and the JSON
def test_capped_entries_are_marked_as_a_lower_bound(monkeypatch):
    built, _ = sample_image(layout_for(16))
    full = analyze(core_image(built))
    assert not full.entries_truncated and statistics(full)["entries_truncated"] is False
    assert "| Map entries (stacktrace) | 5 |" in markdown(full)
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 3)
    capped = analyze(core_image(built))
    assert capped.entries_truncated and statistics(capped)["entries_truncated"] is True
    assert "| Map entries (stacktrace) | 3 read (entry limit; more exist, see the warnings) |" in markdown(capped)
    assert json.loads(to_json(capped))["statistics"]["entries_truncated"] is True


def test_capped_invoke_map_is_marked_as_a_lower_bound(monkeypatch):
    monkeypatch.setattr(budget, "MAX_MAP_ENTRIES", 2)
    built, _ = invoke_image(layout_for(16))
    result = analyze(core_image(built))
    assert result.ok and result.entries_truncated


def test_json_carries_view_warnings():
    built, _ = sample_image(layout_for(16))
    result = analyze(core_image(built))
    assert to_dict(result)["view_warnings"] == []
    data = json.loads(to_json(result, None, ["a read failed"]))
    assert data["view_warnings"] == ["a read failed"]


def test_a_sole_owner_after_a_skipped_type_is_marked_uncertain(monkeypatch):
    """The sample's shared method record is ambiguous; with one of its owners unreadable it is named but
    marked as uncertain."""
    built, _ = invoke_image(layout_for(16))
    baseline = analyze(core_image(built))
    assert not any("uncertain" in m.note for m in baseline.methods)
    _fail_once(monkeypatch, "type_definition")
    result = analyze(core_image(built))
    marked = [m for m in result.methods if "declaring type uncertain" in m.note]
    assert marked  # every sole-owner name is marked once the index is incomplete
    assert len(result.methods) > len(baseline.methods)  # the shared record is no longer ambiguous ...
    newly = {m.address for m in result.methods} - {b.address for b in baseline.methods}
    assert newly and all("declaring type uncertain" in m.note for m in result.methods if m.address in newly)
