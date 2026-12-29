"""The Binary Ninja adapter against the fake API: reading the view, applying and removing names."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from invoke_sample import invoke_image
from naot_builder import CODE_BASE, DATA_BASE, sample_image

from nativeaot_method_map import bn_adapter
from nativeaot_method_map.bn_adapter import (COMMENT_PREFIX, REPORT_KEY, STATE_KEY, TAG_APP, TAG_FRAMEWORK,
                                             Options)
from nativeaot_method_map.core.rtr import layout_for

READ_EXEC = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable
READ = bn.SegmentFlag.SegmentReadable

GET, CONVERT, RUN, SUM, WRITELINE = (CODE_BASE + 0x10, CODE_BASE + 0x20, CODE_BASE + 0x30, CODE_BASE + 0x40,
                                     CODE_BASE + 0x50)


def make_view(built=None, **kwargs):
    built = built or sample_image(layout_for(16))[0]
    segments = [(start, data, READ_EXEC if executable else READ) for start, data, executable in built.segments]
    return bn.BinaryView(segments, image_base=built.image_base, **kwargs)


def analyzed(bv, options=None):
    options = options or Options()
    return bn_adapter.analyze_view(bv, options).result, options


def apply(bv, options=None):
    result, options = analyzed(bv, options)
    return bn_adapter.apply_names(bv, result, options), result


def name_at(bv, address):
    symbol = bv.get_symbol_at(address)
    return None if symbol is None else symbol.name


# reading
def test_build_image_reads_readable_segments_and_pads_short_reads():
    built = sample_image(layout_for(16))[0]
    segments = [(start, data, READ_EXEC if executable else READ) for start, data, executable in built.segments]
    segments.append((0x150000000, b"\x00" * 16, bn.SegmentFlag.SegmentWritable))  # not readable
    segments.append((0x160000000, b"", READ))  # empty
    bv = bn.BinaryView(segments, image_base=built.image_base, short_reads=True)
    image, warnings = bn_adapter.build_image(bv)
    assert warnings == [] and [segment.start for segment in image.segments] == [CODE_BASE, DATA_BASE]
    assert len(image.segments[1].data) == len(built.segments[1][1])  # zero-filled past the short read
    assert image.segments[0].executable and not image.segments[1].executable


def test_build_image_cap_and_fallbacks(monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_READ_BYTES", 0x2000)
    bv = make_view()
    bv.image_base = None
    bv.arch = None
    image, warnings = bn_adapter.build_image(bv)
    assert len(image.segments) == 1 and warnings and "at least" in warnings[0]
    assert image.image_base == bv.start and image.pointer_size == 8
    assert ("warn", f"NativeAOT Method Map: {warnings[0]}") in bn.LOG


def test_pointer_size_from_the_architecture():
    assert bn_adapter.pointer_size(make_view(arch=bn.Architecture("x86", 4))) == 4


def test_overlapping_segments_are_read_once():
    bv = bn.BinaryView([(0x1000, b"\x01" * 8, READ), (0x1004, b"\x02" * 8, READ), (0x1002, b"\x03" * 4, READ)])
    image, _ = bn_adapter.build_image(bv)
    assert [(segment.start, segment.data) for segment in image.segments] == [(0x1000, b"\x01" * 8),
                                                                           (0x1008, b"\x02" * 4)]


def test_analyze_view_reports_unreadable_views():
    bv = bn.BinaryView([(0x1000, b"\x00" * 8, READ)], arch=bn.Architecture("weird", 3))
    outcome = bn_adapter.analyze_view(bv, Options())
    assert outcome.result.status == "error" and "could not be read" in outcome.result.message


def test_thumb_views_clear_the_low_bit():
    layout = layout_for(16)
    from naot_builder import sample_entries, sample_metadata

    entries = sample_entries(sample_metadata(layout))
    for entry in entries:
        entry["target"] += 1
    built, _ = sample_image(layout, entries=entries)
    result, _ = analyzed(make_view(built, arch=bn.Architecture("thumb2", 8)))
    assert [m.address for m in result.methods] == [GET, CONVERT, RUN, SUM, WRITELINE]


# applying
def test_apply_names_functions_comments_tags_in_one_undo_step():
    bv = make_view()
    bv.add_function(GET)
    summary, result = apply(bv)
    assert name_at(bv, GET) == "Demo.App.Box`1::Get" and name_at(bv, WRITELINE) == "System.Console::WriteLine"
    assert summary.named == 5 and summary.created_functions == 4 and summary.kept_existing == 0
    assert summary.framework == 1 and summary.app == 4 and summary.comments == 5 and summary.tags == 4
    assert summary.total_functions == 5 and summary.unnamed_functions == 0
    assert bv.undo_groups == ["undo-0"]
    comment = bv.get_comment_at(CONVERT)
    assert comment.startswith(COMMENT_PREFIX + "Demo.App.Box`1.Convert[System.String](")
    assert "[app; aotapp]" in comment
    assert "hidden from stack traces" in bv.get_comment_at(WRITELINE)
    assert [tag.type.name for tag in bv.get_tags_at(GET)] == [TAG_APP] and bv.get_tags_at(WRITELINE) == []
    assert {name for name in bv.tag_types} == {TAG_APP, TAG_FRAMEWORK}
    state = json.loads(bv.query_metadata(STATE_KEY))
    assert state["version"] == 1 and state["entries"][f"{GET:#x}"]["name"] == "Demo.App.Box`1::Get"
    assert bv.query_metadata(REPORT_KEY).startswith("# NativeAOT Method Map")


def test_apply_is_idempotent():
    bv = make_view()
    apply(bv)
    summary, _ = apply(bv)
    assert summary.named == 0 and summary.already_named == 5 and summary.created_functions == 0
    assert len(bv.get_tags_at(GET)) == 1
    assert bv.undo_groups == ["undo-0", "undo-1"]


def test_existing_names_are_kept_unless_overwrite_is_on():
    bv = make_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "my_get"))
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, RUN, "pdb_name"))
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, SUM, f"sub_{SUM:x}"))
    bv.set_comment_at(CONVERT, "user note")
    summary, _ = apply(bv)
    assert name_at(bv, GET) == "my_get" and name_at(bv, RUN) == "pdb_name"
    assert name_at(bv, SUM) == "Demo.App.Point::Sum"  # default names are replaced
    assert summary.kept_existing == 2 and summary.comments_kept == 1 and bv.get_comment_at(CONVERT) == "user note"
    assert bv.get_tags_at(GET) == []
    summary, _ = apply(bv, Options(overwrite_names=True))
    assert name_at(bv, GET) == "Demo.App.Box`1::Get" and name_at(bv, RUN) == "Demo.App.Outer+Inner::Run"
    assert summary.named == 2 and summary.already_named == 3
    state = bn_adapter.load_state(bv)
    assert state[GET]["prior"] == {"name": "my_get", "user": True}
    assert state[RUN]["prior"] == {"name": "pdb_name", "user": False}
    assert state[SUM]["prior"] is None


def test_renamed_results_update_our_own_names():
    bv = make_view()
    apply(bv)
    state = bn_adapter.load_state(bv)
    state[GET]["name"] = "old"
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "old"))
    bv.store_metadata(STATE_KEY, json.dumps({"version": 1, "entries": {f"{k:#x}": v for k, v in state.items()}}))
    summary, _ = apply(bv)
    assert name_at(bv, GET) == "Demo.App.Box`1::Get" and summary.named == 1


def test_turning_comments_off_removes_only_our_comments():
    bv = make_view()
    apply(bv)
    bv.set_comment_at(GET, "NativeAOT: my own note")
    summary, _ = apply(bv)
    assert bv.get_comment_at(GET) == "NativeAOT: my own note" and summary.comments_kept == 1
    apply(bv, Options(comments=False))
    assert bv.get_comment_at(GET) == "NativeAOT: my own note" and bv.get_comment_at(CONVERT) == ""


def test_options_for_functions_comments_and_tags():
    bv = make_view()
    summary, _ = apply(bv, Options(create_functions=False, comments=False, tag_mode="all"))
    assert summary.created_functions == 0 and bv.functions == [] and summary.named == 5
    assert bv.get_comment_at(GET) == "" and summary.comments == 0
    assert [tag.type.name for tag in bv.get_tags_at(WRITELINE)] == [TAG_FRAMEWORK]
    summary, _ = apply(bv, Options(tag_mode="none"))
    assert bv.get_tags_at(GET) == [] and summary.tags == 0


def test_failure_reverts_every_change():
    bv = make_view()
    bv.fail_on = "store_metadata"
    with pytest.raises(RuntimeError):
        apply(bv)
    assert name_at(bv, GET) is None and bv.functions == [] and bv.get_comment_at(GET) == ""
    assert bv.undo_groups == [] and bv.reverted == 1


def test_invoke_map_comments_mark_partial_names():
    bv = make_view(invoke_image(layout_for(16))[0])
    apply(bv)
    assert "partial: from the reflection InvokeMap" in bv.get_comment_at(CODE_BASE + 0x100)


def test_folded_names_are_listed_in_the_comment():
    layout = layout_for(16)
    from naot_builder import sample_entries, sample_metadata

    entries = sample_entries(sample_metadata(layout))
    entries.append(dict(entries[2], target=GET))
    bv = make_view(sample_image(layout, entries=entries)[0])
    apply(bv)
    assert "Also at this address: Demo.App.Outer+Inner::Run" in bv.get_comment_at(GET)


# removing
def test_remove_restores_prior_names_and_removes_our_annotations():
    bv = make_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "my_get"))
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, RUN, "pdb_name"))
    apply(bv, Options(overwrite_names=True, tag_mode="all"))
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, SUM, "renamed_later"))
    bv.set_comment_at(CONVERT, "edited by the user")
    counts = bn_adapter.remove_annotations(bv)
    assert name_at(bv, GET) == "my_get" and name_at(bv, RUN) == "pdb_name"
    assert name_at(bv, SUM) == "renamed_later" and name_at(bv, WRITELINE) is None
    assert counts == {"names": 4, "restored": 1, "comments": 4, "tags": 5, "changed_since": 1}
    assert bv.get_comment_at(CONVERT) == "edited by the user" and bv.get_comment_at(GET) == ""
    assert all(bv.get_tags_at(address) == [] for address in (GET, CONVERT, RUN, SUM, WRITELINE))
    with pytest.raises(KeyError):
        bv.query_metadata(STATE_KEY)
    assert len(bv.functions) == 5  # created functions stay
    assert bv.undo_groups == ["undo-0", "undo-1"]
    assert bn_adapter.remove_annotations(bv) == {"names": 0, "restored": 0, "comments": 0, "tags": 0,
                                                 "changed_since": 0}


def test_remove_failure_reverts():
    bv = make_view()
    apply(bv)
    bv.fail_on = "define_user_symbol"
    state = bn_adapter.load_state(bv)
    state[GET]["prior"] = {"name": "x", "user": True}
    bv.store_metadata(STATE_KEY, json.dumps({"version": 1, "entries": {f"{k:#x}": v for k, v in state.items()}}))
    with pytest.raises(RuntimeError):
        bn_adapter.remove_annotations(bv)
    assert name_at(bv, GET) == "Demo.App.Box`1::Get" and bv.reverted == 1


@pytest.mark.parametrize("stored", [
    "not json", json.dumps([1]), json.dumps({"version": 2, "entries": {}}),
    json.dumps({"version": 1, "entries": {"0x10": "bad", "0x20": {"name": 3}}}),
    json.dumps({"version": 1, "entries": {"zz": {"name": "a"}}}), 7,
])
def test_corrupt_state_is_ignored(stored):
    bv = make_view()
    bv.store_metadata(STATE_KEY, stored)
    assert bn_adapter.load_state(bv) == {}


def test_state_accepts_bytes_and_dicts():
    bv = make_view()
    payload = {"version": 1, "entries": {"0x10": {"name": "a"}}}
    bv.store_metadata(STATE_KEY, json.dumps(payload).encode())
    assert bn_adapter.load_state(bv) == {0x10: {"name": "a"}}
    bv.store_metadata(STATE_KEY, payload)
    assert bn_adapter.load_state(bv) == {0x10: {"name": "a"}}


# export and summaries
def test_export_json_and_summary_lines(tmp_path):
    bv = make_view()
    outcome = bn_adapter.analyze_view(bv, Options())
    path = tmp_path / "methods.json"
    assert bn_adapter.export_json(outcome, str(path)) == 5
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["methods"][0]["name"] == "Demo.App.Box`1::Get"
    assert bn_adapter.summary_line(outcome) == "5 method names (1 framework, 4 app) from the stacktrace data"
    outcome.summary = bn_adapter.apply_names(bv, outcome.result, Options())
    assert "5 functions named, 0 existing names kept, 5 functions created" in bn_adapter.summary_line(outcome)
    outcome.warnings.append("a view warning")
    assert "## View\n\n- a view warning" in outcome.markdown("x.exe")
    empty = bn_adapter.analyze_view(bn.BinaryView([(0x1000, b"\x00" * 32, READ)]), Options())
    assert bn_adapter.summary_line(empty) == empty.result.message


def test_counting_unnamed_functions_reports_progress_and_can_be_cancelled():
    bv = make_view()
    result, options = analyzed(bv)
    seen = []
    bn_adapter.apply_names(bv, result, options, seen.append)
    assert any(message.startswith("counting unnamed functions") for message in seen)

    other = make_view()
    result, options = analyzed(other)

    def cancel(message):
        if message.startswith("counting"):
            raise bn_adapter.Cancelled("cancelled")

    with pytest.raises(bn_adapter.Cancelled):
        bn_adapter.apply_names(other, result, options, cancel)
    assert name_at(other, GET) is None and other.functions == [] and other.reverted == 1


# failed reads
@pytest.mark.parametrize("failure", ["none", "empty", "short", "raise"])
def test_failed_or_short_reads_of_backed_bytes_are_reported(monkeypatch, failure):
    bv = make_view()
    real = bv.read

    def read(addr, length):
        if failure == "raise":
            raise OSError("device gone")
        data = real(addr, length)
        return {"none": None, "empty": b"", "short": data[: len(data) // 2]}[failure]

    monkeypatch.setattr(bv, "read", read)
    image, warnings = bn_adapter.build_image(bv)
    assert [len(segment.data) for segment in image.segments] == [segment.length for segment in bv.segments]
    assert len(warnings) == 2 and all("read as zeros" in warning for warning in warnings)
    assert all(("warn", f"NativeAOT Method Map: {warning}") in bn.LOG for warning in warnings)
    if failure == "raise":
        assert "OSError: device gone" in warnings[0]
    outcome = bn_adapter.analyze_view(bv, Options())
    assert len(outcome.warnings) == 2 and "## View" in outcome.markdown()


def test_unbacked_bytes_past_the_file_data_are_zero_filled_silently():
    bv = make_view(short_reads=True)  # the second half of each segment is not backed by the file
    image, warnings = bn_adapter.build_image(bv)
    assert warnings == [] and not [entry for entry in bn.LOG if entry[0] == "warn"]
    segment = bv.segments[1]
    assert image.segments[1].data[segment.data_length:] == bytes(segment.length - segment.data_length)


def test_backed_length_without_segment_data_length():
    class Bare:
        start = 0x1000

    assert bn_adapter._backed_length(Bare(), 0x1000, 0x40) == 0x40


# stored state that cannot be read whole
def _store(bv, entries, version=1):
    bv.store_metadata(STATE_KEY, json.dumps({"version": version,
                                             "entries": {f"{k:#x}": v for k, v in entries.items()}}))


def test_corrupt_state_with_overwrite_keeps_the_record_and_recognizes_our_names():
    bv = make_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "my_get"))
    apply(bv, Options(overwrite_names=True))
    bv.store_metadata(STATE_KEY, "{not json")
    warnings = []
    result, options = analyzed(bv, Options(overwrite_names=True))
    summary = bn_adapter.apply_names(bv, result, options, warnings=warnings)
    assert summary.already_named == 5 and summary.named == 0 and summary.comments == 5
    assert len(warnings) == 1 and "not valid JSON" in warnings[0] and bn_adapter.STATE_BACKUP_KEY in warnings[0]
    assert ("warn", f"NativeAOT Method Map: {warnings[0]}") in bn.LOG
    assert bv.query_metadata(bn_adapter.STATE_BACKUP_KEY) == "{not json"  # kept, never overwritten
    assert "## View" in bv.query_metadata(REPORT_KEY)
    assert len(bv.get_tags_at(GET)) == 1  # no duplicate tag
    state = bn_adapter.load_state(bv)
    assert state[GET]["prior"] is None  # our own name is never recorded as a prior user name
    counts = bn_adapter.remove_annotations(bv)
    assert name_at(bv, GET) is None and counts["restored"] == 0  # never puts our name back as "prior"
    assert counts["names"] == 5 and counts["comments"] == 5 and counts["tags"] == 4
    assert bv.get_comment_at(GET) == "" and bv.get_tags_at(GET) == []
    assert bv.query_metadata(bn_adapter.STATE_BACKUP_KEY) == "{not json"


def test_corrupt_state_without_overwrite_still_lets_remove_clean_up():
    bv = make_view()
    apply(bv)
    bv.store_metadata(STATE_KEY, "{not json")
    summary, _ = apply(bv)
    assert summary.kept_existing == 0 and summary.already_named == 5 and summary.comments_kept == 0
    counts = bn_adapter.remove_annotations(bv)
    assert counts == {"names": 5, "restored": 0, "comments": 5, "tags": 4, "changed_since": 0}
    assert all(name_at(bv, address) is None and bv.get_comment_at(address) == ""
               for address in (GET, CONVERT, RUN, SUM, WRITELINE))


def test_damaged_state_does_not_claim_foreign_annotations():
    bv = make_view()
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "Demo.App.Box`1::Get"))  # from elsewhere
    bv.set_comment_at(CONVERT, "NativeAOT: written by hand")
    bv.store_metadata(STATE_KEY, json.dumps([1]))
    summary, _ = apply(bv)
    assert summary.kept_existing == 1 and name_at(bv, GET) == "Demo.App.Box`1::Get"
    assert bv.get_comment_at(CONVERT) == "NativeAOT: written by hand" and summary.comments_kept == 1
    assert bv.query_metadata(bn_adapter.STATE_BACKUP_KEY) == json.dumps([1])


def test_partly_malformed_state_keeps_the_readable_records():
    bv = make_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "my_get"))
    apply(bv, Options(overwrite_names=True))
    state = bn_adapter.load_state(bv)
    state[RUN] = {"name": 3}
    _store(bv, state)
    raw = bv.query_metadata(STATE_KEY)
    damaged = bn_adapter.read_state(bv)
    assert damaged.damaged and "1 of 5 records" in damaged.problem and GET in damaged.entries
    warnings = []
    counts = bn_adapter.remove_annotations(bv, warnings=warnings)
    assert name_at(bv, GET) == "my_get" and counts["restored"] == 1
    assert warnings and bv.query_metadata(bn_adapter.STATE_BACKUP_KEY) == raw


@pytest.mark.parametrize("version", [2, 99])
def test_state_from_a_newer_version_blocks_apply_and_remove(version):
    bv = make_view()
    apply(bv)
    state = bn_adapter.load_state(bv)
    _store(bv, state, version)
    raw = bv.query_metadata(STATE_KEY)
    before = (dict(bv._user_symbols), dict(bv._comments), {k: list(v) for k, v in bv._tags.items()})
    with pytest.raises(bn_adapter.StateError, match="newer version"):
        apply(bv)
    with pytest.raises(bn_adapter.StateError, match="newer version"):
        bn_adapter.remove_annotations(bv)
    assert bv.query_metadata(STATE_KEY) == raw and bv.undo_groups == ["undo-0"] and bv.reverted == 0
    assert before == (dict(bv._user_symbols), dict(bv._comments), {k: list(v) for k, v in bv._tags.items()})
    with pytest.raises(KeyError):
        bv.query_metadata(bn_adapter.STATE_BACKUP_KEY)
    assert any(level == "warn" and "newer version" in text for level, text in bn.LOG)


@pytest.mark.parametrize("stored", ["{bad", json.dumps({"version": 0, "entries": {}}),
                                    json.dumps({"version": "1", "entries": {}}),
                                    json.dumps({"version": True, "entries": {}}),
                                    json.dumps({"version": 1, "entries": []}), 7])
def test_unreadable_states_are_damaged_not_blocked(stored):
    bv = make_view()
    bv.store_metadata(STATE_KEY, stored)
    state = bn_adapter.read_state(bv)
    assert state.damaged and not state.blocked and state.raw == stored and state.entries == {}


@pytest.mark.parametrize("record", [
    {"name": "a", "prior": "x"}, {"name": "a", "prior": {"name": 1}}, {"name": "a", "comment": 5},
    {"name": "a", "tag": ["t"]}, {"name": "a"}, {"name": "a", "prior": {"name": "b", "user": True}},
])
def test_record_validation(record):
    valid = record in ({"name": "a"}, {"name": "a", "prior": {"name": "b", "user": True}})
    assert bn_adapter._valid_record(record) == valid


def test_unknown_metadata_failure_blocks(monkeypatch):
    bv = make_view()
    monkeypatch.setattr(bv, "query_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("core error")))
    state = bn_adapter.read_state(bv)
    assert state.blocked and "RuntimeError: core error" in state.problem
    assert bn_adapter.load_state(bv) == {}
    with pytest.raises(bn_adapter.StateError):
        apply(bv)
    assert bv.undo_groups == [] and name_at(bv, GET) is None


def test_backups_never_overwrite_earlier_backups(monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_STATE_BACKUPS", 2)
    bv = make_view()
    for raw in ["{one", "{two"]:
        bv.store_metadata(STATE_KEY, raw)
        apply(bv)
    assert bv.query_metadata(bn_adapter.STATE_BACKUP_KEY) == "{one"
    assert bv.query_metadata(bn_adapter.STATE_BACKUP_KEY + ".2") == "{two"
    bv.store_metadata(STATE_KEY, "{three")
    with pytest.raises(bn_adapter.StateError, match="backup keys"):
        apply(bv)
    assert bv.query_metadata(STATE_KEY) == "{three" and bv.reverted == 1


INJECTED = ("read", "query_metadata", "store_metadata", "get_symbol_at", "define_user_symbol", "add_function",
            "get_comment_at", "set_comment_at", "get_tags_at", "add_tag", "remove_user_data_tag",
            "undefine_user_symbol", "remove_metadata", "get_tag_type")


@pytest.mark.parametrize("call", INJECTED)
@pytest.mark.parametrize("damaged", [False, True])
def test_fault_injection_never_loses_a_stored_record(monkeypatch, call, damaged):
    """Any adapter call may fail; the stored record (and a damaged one's backup) must survive intact."""
    bv = make_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "my_get"))
    apply(bv, Options(overwrite_names=True, tag_mode="all"))
    if damaged:
        state = bn_adapter.load_state(bv)
        state[RUN] = {"name": None}
        _store(bv, state)
    original = bv.query_metadata(STATE_KEY)
    backup = None

    def fail(*_args, **_kwargs):
        raise RuntimeError(f"injected failure in {call}")

    for action in (lambda: apply(bv, Options(overwrite_names=True, tag_mode="all")),
                   lambda: bn_adapter.remove_annotations(bv)):
        monkeypatch.setattr(bv, call, fail)
        try:
            action()
            failed = False
        except (RuntimeError, bn_adapter.StateError):
            failed = True
        monkeypatch.undo()
        try:
            current = bv.query_metadata(STATE_KEY)
        except KeyError:
            current = None
        try:
            kept = bv.query_metadata(bn_adapter.STATE_BACKUP_KEY)
        except KeyError:
            kept = None
        if failed:  # nothing changed: the stored record and any backup are exactly as before
            assert current == original and kept == backup
            continue
        if damaged and backup is None:
            assert kept == original  # a damaged record is set aside before it is replaced or removed
            backup = kept
        assert kept == backup
        if current is not None and call != "remove_metadata":
            assert bn_adapter.load_state(bv)[GET]["prior"] == {"name": "my_get", "user": True}
        original = current
        if current is None:
            break


def test_reapply_and_remove_keep_user_tags_of_the_same_type():
    bv = make_view()
    apply(bv)
    bv.add_tag(GET, TAG_APP, "my own note", True)
    summary, _ = apply(bv)
    assert sorted(tag.data for tag in bv.get_tags_at(GET)) == ["Demo.App.Box`1::Get", "my own note"]
    counts = bn_adapter.remove_annotations(bv)
    assert [tag.data for tag in bv.get_tags_at(GET)] == ["my own note"] and counts["tags"] == 4


def test_func_prefixed_names_are_not_default_names():
    bv = make_view()
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, f"func_{GET:x}"))
    bv.define_auto_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, RUN, f"j_sub_{RUN:x}"))
    summary, _ = apply(bv)
    assert name_at(bv, GET) == f"func_{GET:x}" and summary.kept_existing == 1
    assert name_at(bv, RUN) == "Demo.App.Outer+Inner::Run"


def test_remove_reports_a_stored_record_it_could_not_remove(monkeypatch):
    bv = make_view()
    apply(bv)

    def fail(key):
        raise RuntimeError(f"core refused {key}")

    monkeypatch.setattr(bv, "remove_metadata", fail)
    warnings = []
    counts = bn_adapter.remove_annotations(bv, warnings=warnings)
    assert counts["names"] == 5 and counts["metadata_kept"] == 2
    assert len(warnings) == 2 and all("could not be removed" in w and "RuntimeError" in w for w in warnings)
    assert all(("warn", f"NativeAOT Method Map: {w}") in bn.LOG for w in warnings)
    assert bv.query_metadata(STATE_KEY)  # the record stays, and the user was told


def test_remove_of_an_absent_record_is_silent():
    bv = make_view()
    counts = bn_adapter.remove_annotations(bv)
    assert "metadata_kept" not in counts and not [entry for entry in bn.LOG if entry[0] == "warn"]
