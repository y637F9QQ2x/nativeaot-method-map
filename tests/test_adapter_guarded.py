"""Fault injection for every Binary Ninja property the adapter reads: one failing read never ends the
analysis or undoes applied names; it is logged at warn level and noted in the report and the JSON."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from naot_builder import sample_image

from nativeaot_method_map import bn_adapter
from nativeaot_method_map.bn_adapter import Options
from nativeaot_method_map.core.rtr import layout_for

READ_EXEC = bn.SegmentFlag.SegmentReadable | bn.SegmentFlag.SegmentExecutable
READ = bn.SegmentFlag.SegmentReadable
PREFIX = "NativeAOT Method Map: "


class BrokenSegment:
    """Proxies a fake segment; reading ``bad`` raises."""

    def __init__(self, inner, bad):
        self._inner = inner
        self._bad = bad

    def __getattr__(self, name):
        if name == self._bad:
            raise RuntimeError(f"injected failure reading {name}")
        return getattr(self._inner, name)


def _segments():
    built = sample_image(layout_for(16))[0]
    return built, [(start, data, READ_EXEC if executable else READ) for start, data, executable in built.segments]


class SegmentView(bn.BinaryView):
    broken_index = 0
    broken_attr = ""

    @property
    def segments(self):
        listed = list(self._segments)
        listed[self.broken_index] = BrokenSegment(listed[self.broken_index], self.broken_attr)
        return listed


def _segment_view(index, attr):
    built, segments = _segments()
    bv = SegmentView(segments, image_base=built.image_base)
    bv.broken_index, bv.broken_attr = index, attr
    return bv


def _logged(warnings):
    return all(("warn", PREFIX + warning) in bn.LOG for warning in warnings)


@pytest.mark.parametrize("attr", ["start", "end", "readable", "executable"])
@pytest.mark.parametrize("index", [0, 1])
def test_a_segment_with_an_unreadable_property_is_skipped(index, attr):
    bv = _segment_view(index, attr)
    outcome = bn_adapter.analyze_view(bv, Options())  # must not raise
    skipped = [w for w in outcome.warnings if w.startswith(f"segment {index} could not be read")]
    assert len(skipped) == 1 and f"injected failure reading {attr}" in skipped[0] and "at least some" in skipped[0]
    assert _logged(skipped)
    assert outcome.result.status in ("ok", "no_header", "no_method_map", "error")
    assert "## View" in outcome.markdown() and skipped[0] in outcome.markdown()


def test_an_unreadable_backed_length_assumes_the_whole_segment():
    bv = _segment_view(1, "data_length")
    outcome = bn_adapter.analyze_view(bv, Options())
    assert outcome.result.ok, outcome.result.message
    assert any(w.startswith("the backed length of the segment at") for w in outcome.warnings)
    assert _logged(outcome.warnings)


class AttributeView(bn.BinaryView):
    """``broken`` names attributes whose read raises (instance attributes included)."""

    broken: tuple[str, ...] = ()

    def __getattribute__(self, name):
        if name in type(self).broken:
            raise RuntimeError(f"injected failure reading {name}")
        return super().__getattribute__(name)


def _attribute_view(*broken):
    built, segments = _segments()
    cls = type("Broken", (AttributeView,), {"broken": broken})
    return cls(segments, image_base=built.image_base)


@pytest.mark.parametrize("broken, expected", [
    (("image_base",), "the view's image base"),
    (("image_base", "start"), "the view's start address"),
    (("arch",), "the view's pointer size"),
    (("arch",), "the view's architecture name"),
    (("address_size", "arch"), "the view's pointer size"),
])
def test_unreadable_view_properties_fall_back_and_warn(broken, expected):
    bv = _attribute_view(*broken)
    outcome = bn_adapter.analyze_view(bv, Options())
    assert any(w.startswith(expected + " could not be read") for w in outcome.warnings), outcome.warnings
    assert _logged(outcome.warnings)


def test_view_warnings_reach_the_json_export(tmp_path):
    bv = _segment_view(1, "data_length")
    outcome = bn_adapter.analyze_view(bv, Options())
    path = tmp_path / "out.json"
    bn_adapter.export_json(outcome, str(path))
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["view_warnings"] == outcome.warnings and data["view_warnings"]


def test_guarded_returns_the_value_or_the_fallback():
    warnings: list[str] = []
    assert bn_adapter.guarded(lambda: 3, 0, "x", "y", warnings) == 3 and warnings == []
    assert bn_adapter.guarded(lambda: 1 // 0, 7, "the thing", "7 is used", warnings) == 7
    assert warnings == ["the thing could not be read (ZeroDivisionError: integer division or modulo by zero); 7 is used"]
    assert bn_adapter.guarded(lambda: 1 // 0, None, "a", "b", None) is None  # no list: only logged
    assert ("warn", PREFIX + "a could not be read (ZeroDivisionError: integer division or modulo by zero); b") in bn.LOG


# the unnamed-function statistic never undoes applied names
def _apply(bv):
    outcome = bn_adapter.analyze_view(bv, Options())
    warnings: list[str] = []
    summary = bn_adapter.apply_names(bv, outcome.result, Options(), warnings=warnings)
    return summary, warnings


def _view():
    built, segments = _segments()
    return bn.BinaryView(segments, image_base=built.image_base)


def test_a_failing_symbol_read_while_counting_only_lowers_the_statistic(monkeypatch):
    bv = _view()
    original = bv.get_symbol_at
    counting = {"on": False}
    real_count = bn_adapter._count_unnamed

    def count(view, progress=bn_adapter._noop, warnings=None):
        counting["on"] = True
        try:
            return real_count(view, progress, warnings)
        finally:
            counting["on"] = False

    def symbol_at(address):
        if counting["on"] and address % 0x20 == 0x10:
            raise RuntimeError("injected symbol failure")
        return original(address)

    monkeypatch.setattr(bn_adapter, "_count_unnamed", count)
    monkeypatch.setattr(bv, "get_symbol_at", symbol_at)
    summary, warnings = _apply(bv)
    assert summary.named == 5 and bv.reverted == 0 and bv.undo_groups  # the names stay applied
    note = [w for w in warnings if "functions could not be read" in w]
    assert len(note) == 1 and "at least" in note[0] and "RuntimeError: injected symbol failure" in note[0]
    assert _logged(note)
    report = bv.query_metadata(bn_adapter.REPORT_KEY)
    assert note[0] in report


class FunctionsView(bn.BinaryView):
    mode = "raise"

    @property
    def functions(self):
        listed = [self._functions[address] for address in sorted(self._functions)]
        if self.mode == "raise":
            raise RuntimeError("injected function list failure")

        def generate():
            yield listed[0]
            raise RuntimeError("injected failure after one function")

        return generate()


@pytest.mark.parametrize("mode, expected", [("raise", "the view's function list could not be read"),
                                            ("partial", "listing the view's functions failed after 1")])
def test_an_unreadable_function_list_keeps_the_names(mode, expected):
    built, segments = _segments()
    bv = FunctionsView(segments, image_base=built.image_base)
    bv.mode = mode
    summary, warnings = _apply(bv)
    assert summary.named == 5 and bv.reverted == 0
    assert any(w.startswith(expected) for w in warnings) and _logged(warnings)
    assert summary.total_functions == (0 if mode == "raise" else 1)


def test_counting_polls_progress_and_honours_cancellation():
    bv = _view()
    outcome = bn_adapter.analyze_view(bv, Options())

    def progress(message):
        if message.startswith("counting unnamed"):
            raise bn_adapter.Cancelled("cancelled")

    with pytest.raises(bn_adapter.Cancelled):
        bn_adapter.apply_names(bv, outcome.result, Options(), progress)
    assert bv.reverted == 1 and bn_adapter.load_state(bv) == {}  # cancelling reverts the whole undo group


# one failing Binary Ninja call during Apply skips only its method
from naot_builder import CODE_BASE  # noqa: E402

from nativeaot_method_map import plugin  # noqa: E402

GET = CODE_BASE + 0x10
PER_FUNCTION_CALLS = ("get_function_at", "add_function", "get_symbol_at", "define_user_symbol", "get_comment_at",
                      "set_comment_at", "add_tag")


def _fail_at(monkeypatch, bv, call, address=GET, only_first=False):
    """Make ``bv.<call>`` raise for ``address`` (while applying; the statistic and Remove are unaffected)."""
    original = getattr(bv, call)
    state = {"armed": True}

    def failing(*args, **kwargs):
        target = args[0] if args else None
        if hasattr(target, "address"):  # define_user_symbol(Symbol)
            target = target.address
        if state["armed"] and target == address:
            if only_first:
                state["armed"] = False
            raise RuntimeError(f"injected {call} failure")
        return original(*args, **kwargs)

    monkeypatch.setattr(bv, call, failing)
    return state


@pytest.mark.parametrize("call", PER_FUNCTION_CALLS)
def test_one_failing_call_skips_only_that_method(monkeypatch, call):
    bv = _view()
    outcome = bn_adapter.analyze_view(bv, Options())
    _fail_at(monkeypatch, bv, call)
    warnings: list[str] = []
    summary = bn_adapter.apply_names(bv, outcome.result, Options(), warnings=warnings)
    assert bv.reverted == 0 and bv.undo_groups and summary.failed_functions == 1
    note = [w for w in warnings if w.startswith("annotating 1 of 5 methods failed")]
    assert len(note) == 1 and f"injected {call} failure" in note[0] and f"{GET:#x}" in note[0] and _logged(note)
    assert note[0] in bv.query_metadata(bn_adapter.REPORT_KEY)
    assert "| Methods whose annotation failed (see View) | 1 |" in bv.query_metadata(bn_adapter.REPORT_KEY)
    for address in (CODE_BASE + 0x20, CODE_BASE + 0x30, CODE_BASE + 0x40, CODE_BASE + 0x50):
        assert bv.get_symbol_at(address) is not None  # the other methods are named


@pytest.mark.parametrize("call", ["set_comment_at", "add_tag"])
def test_a_name_kept_by_a_failed_method_is_recorded_and_removable(monkeypatch, call):
    bv = _view()
    outcome = bn_adapter.analyze_view(bv, Options())
    state = _fail_at(monkeypatch, bv, call)
    bn_adapter.apply_names(bv, outcome.result, Options())
    assert bv.get_symbol_at(GET).name == "Demo.App.Box`1::Get"
    assert bn_adapter.load_state(bv)[GET]["name"] == "Demo.App.Box`1::Get"
    state["armed"] = False
    counts = bn_adapter.remove_annotations(bv)
    assert bv.get_symbol_at(GET) is None and counts["names"] == 5


def test_a_failed_comment_keeps_the_earlier_comment_owned(monkeypatch):
    bv = _view()
    bn_adapter.apply_names(bv, bn_adapter.analyze_view(bv, Options()).result, Options())
    before = bv.get_comment_at(GET)
    result = bn_adapter.analyze_view(bv, Options()).result
    result.methods[0].note = "changed"  # the comment text changes, so it is written again (and fails)
    state = _fail_at(monkeypatch, bv, "set_comment_at")
    bn_adapter.apply_names(bv, result, Options())
    assert bv.get_comment_at(GET) == before and bn_adapter.load_state(bv)[GET]["comment"] == before
    state["armed"] = False
    bn_adapter.remove_annotations(bv)
    assert bv.get_comment_at(GET) == ""


def test_every_method_failing_reverts_the_whole_apply(monkeypatch):
    bv = _view()
    outcome = bn_adapter.analyze_view(bv, Options())
    monkeypatch.setattr(bv, "define_user_symbol", lambda symbol: (_ for _ in ()).throw(RuntimeError("all fail")))
    with pytest.raises(RuntimeError, match="all fail"):
        bn_adapter.apply_names(bv, outcome.result, Options())
    assert bv.reverted == 1 and bv.undo_groups == []


def test_leading_failures_abort_early_but_later_ones_do_not(monkeypatch):
    monkeypatch.setattr(bn_adapter, "MAX_LEADING_FAILURES", 2)
    failures = bn_adapter.ApplyFailures(10)
    calls = []

    def boom():
        calls.append(1)
        raise ValueError("bad")

    failures.run(1, boom)
    with pytest.raises(ValueError):
        failures.run(2, boom)
    later = bn_adapter.ApplyFailures(10)
    later.run(1, lambda: None)
    for address in range(2, 11):
        later.run(address, boom)
    assert later.count == 9
    notes: list[str] = []
    later.report(notes)
    assert notes and notes[0].startswith("annotating 9 of 10 methods failed") and notes[0].count("0x") == 8
    assert ", ..." in notes[0]


def test_cancellation_inside_a_method_is_never_swallowed():
    failures = bn_adapter.ApplyFailures(3)

    def cancel():
        raise bn_adapter.Cancelled("cancelled")

    with pytest.raises(bn_adapter.Cancelled):
        failures.run(1, cancel)
    assert failures.count == 0


@pytest.mark.parametrize("call", ["get_tag_type", "create_tag_type"])
def test_failing_tag_types_apply_names_without_tags(monkeypatch, call):
    bv = _view()
    outcome = bn_adapter.analyze_view(bv, Options())

    def boom(*args, **kwargs):
        raise RuntimeError(f"injected {call} failure")

    monkeypatch.setattr(bv, call, boom)
    warnings: list[str] = []
    summary = bn_adapter.apply_names(bv, outcome.result, Options(tag_mode="all"), warnings=warnings)
    assert summary.named == 5 and summary.tags == 0 and summary.failed_functions == 0 and bv.reverted == 0
    note = [w for w in warnings if w.startswith("the NativeAOT tag types could not be set up")]
    assert len(note) == 1 and "no tags were added" in note[0] and _logged(note)


def test_one_failing_method_still_shows_the_report_from_the_command(monkeypatch):
    bv = _view()
    _fail_at(monkeypatch, bv, "set_comment_at")
    task = plugin.apply_command(bv)
    assert task.outcome == "done" and bv.reverted == 0
    assert bn.REPORTS and "annotating 1 of 5 methods failed" in bn.REPORTS[-1][1]


class SegmentsView(bn.BinaryView):
    @property
    def segments(self):
        raise RuntimeError("segments boom")


def test_an_unreadable_segment_list_is_reported_not_fatal():
    built, segments = _segments()
    bv = SegmentsView(segments, image_base=built.image_base)
    outcome = bn_adapter.analyze_view(bv, Options())
    note = [w for w in outcome.warnings if w.startswith("the view's segment list could not be read")]
    assert len(note) == 1 and "segments boom" in note[0] and _logged(note)
    assert outcome.result.status == "no_header" and note[0] in outcome.markdown()
    task = plugin.report_command(bv)
    assert task.outcome == "done" and "segments boom" in bn.REPORTS[-1][1]
