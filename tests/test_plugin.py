"""Commands, settings and background tasks of plugin.py against the fake API."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest
from naot_builder import CODE_BASE, sample_image
from test_adapter import make_view, name_at

from nativeaot_method_map import bn_adapter, plugin
from nativeaot_method_map.core.rtr import layout_for

GET = CODE_BASE + 0x10


@pytest.fixture
def settings():
    plugin._register_settings()
    return bn.Settings()


def test_settings_register_cleanly(settings):
    assert bn.Settings.rejected == []
    assert bn.Settings.groups == {"nativeaot_method_map": "NativeAOT Method Map"}
    assert [key for key, _ in plugin.SETTINGS] == list(bn.Settings.schema)
    plugin._register_settings()  # a second registration is tolerated silently
    assert not [entry for entry in bn.LOG if entry[0] == "warn"]


def test_settings_registration_failure_is_logged(monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert any("could not register setting" in text for level, text in bn.LOG if level == "warn")


def test_load_options_defaults_and_values(settings):
    assert plugin.load_options() == bn_adapter.Options()
    settings.set_string_list(plugin.PREFIXES_KEY, ["Contoso.", " Contoso", "System"])
    settings.set_bool(plugin.OVERWRITE_KEY, True)
    settings.set_bool(plugin.CREATE_KEY, False)
    settings.set_bool(plugin.COMMENTS_KEY, False)
    settings.set_bool(plugin.INVOKE_MAP_KEY, False)
    settings.set_string(plugin.TAGS_KEY, "all")
    options = plugin.load_options(make_view())
    assert options == bn_adapter.Options(("Contoso", "System"), False, True, False, False, "all")
    settings.set_string(plugin.TAGS_KEY, "bogus")
    assert plugin.load_options().tag_mode == "app"


def test_load_options_without_registered_settings():
    assert plugin.load_options() == bn_adapter.Options()


def test_apply_command_names_and_shows_the_report(settings):
    bv = make_view()
    task = plugin.apply_command(bv)
    assert task.outcome == "done" and task.finished and task.can_cancel
    assert name_at(bv, GET) == "Demo.App.Box`1::Get"
    title, contents, _ = bn.REPORTS[-1]
    assert title == "NativeAOT Method Map: sample.exe" and "## Applied to the view" in contents
    assert any("5 method names" in text for level, text in bn.LOG if level == "info")


def test_apply_command_on_a_non_nativeaot_view(settings):
    bv = bn.BinaryView([(0x1000, b"\x00" * 64, bn.SegmentFlag.SegmentReadable)], filename="C:\\x\\plain.exe")
    task = plugin.apply_command(bv)
    assert task.outcome == "done" and bv.undo_groups == []
    assert bn.REPORTS[-1][0] == "NativeAOT Method Map: plain.exe"
    assert any("No NativeAOT" in text for level, text in bn.LOG if level == "warn")


def test_cancellation_changes_nothing(settings):
    bv = make_view()
    bn.BackgroundTaskThread.cancel_after = 3
    task = plugin.apply_command(bv)
    assert task.outcome == "cancelled" and name_at(bv, GET) is None and bv.undo_groups == []
    assert bn.REPORTS == []


def test_cancellation_during_apply_reverts(settings, monkeypatch):
    bv = make_view()
    real_apply = bn_adapter.apply_names

    def apply_then_cancel(view, result, options, progress, *rest):
        def cancelling(message):
            bn.BackgroundTaskThread.started[-1].cancel()
            progress(message)

        return real_apply(view, result, options, cancelling, *rest)

    monkeypatch.setattr(bn_adapter, "apply_names", apply_then_cancel)
    task = plugin.apply_command(bv)
    assert task.outcome == "cancelled" and name_at(bv, GET) is None and bv.reverted == 1


def test_failures_are_reported(settings):
    bv = make_view()
    bv.fail_on = "define_user_symbol"
    task = plugin.apply_command(bv)
    assert task.outcome == "failed" and "RuntimeError" in task.error
    assert bn.MESSAGES and bn.MESSAGES[-1][2] == bn.MessageBoxIcon.ErrorIcon
    assert name_at(bv, GET) is None


def test_report_command_does_not_change_the_view(settings):
    bv = make_view()
    task = plugin.report_command(bv)
    assert task.outcome == "done" and bv.undo_groups == [] and name_at(bv, GET) is None
    assert "## Coverage" in bn.REPORTS[-1][1] and "## Applied to the view" not in bn.REPORTS[-1][1]


def test_export_command(settings, tmp_path):
    bv = make_view()
    assert plugin.export_command(bv) is None  # dialog cancelled
    target = tmp_path / "out.json"
    bn.queue_response("save_filename", str(target).encode())
    task = plugin.export_command(bv)
    assert task.outcome == "done" and json.loads(target.read_text(encoding="utf-8"))["status"] == "ok"
    assert any(f"wrote 5 methods to {target}" in text for _, text in bn.LOG)
    bn.queue_response("save_filename", "   ")
    assert plugin.export_command(bv) is None


def test_remove_command(settings):
    bv = make_view()
    plugin.apply_command(bv)
    bv.define_user_symbol(bn.Symbol(bn.SymbolType.FunctionSymbol, GET, "mine"))
    task = plugin.remove_command(bv)
    assert task.outcome == "done" and task.value["names"] == 4 and name_at(bv, GET) == "mine"
    assert any("were changed after they were applied" in text for level, text in bn.LOG if level == "warn")


def test_validity_and_helpers():
    assert plugin._is_valid(make_view()) and not plugin._is_valid(None)

    class Broken:
        @property
        def arch(self):
            raise RuntimeError("closed")

        file = None

    assert not plugin._is_valid(Broken())
    assert plugin._view_name(Broken()) == ""
    assert plugin._path(None) is None and plugin._path(b" a.json ") == "a.json"


def test_invoke_map_view_through_the_command(settings):
    from invoke_sample import invoke_image

    bv = make_view(invoke_image(layout_for(10))[0])
    plugin.apply_command(bv)
    assert "Invoke map entries without a metadata handle" in bn.REPORTS[-1][1]
    assert any("InvokeMap" in text for level, text in bn.LOG if level == "warn")


def test_thirty_two_bit_architecture_view(settings):
    built = sample_image(layout_for(16), pointer_size=4)[0]
    bv = make_view(built, arch=bn.Architecture("x86", 4))
    plugin.apply_command(bv)
    assert "| Named entry points | 5 |" in bn.REPORTS[-1][1]
    assert name_at(bv, 0x401010) == "Demo.App.Box`1::Get"


def test_commands_refuse_a_state_from_a_newer_version(settings):
    bv = make_view()
    bv.store_metadata(bn_adapter.STATE_KEY, json.dumps({"version": 2, "entries": {}}))
    for command in (plugin.apply_command, plugin.remove_command):
        task = command(bv)
        assert task.outcome == "failed" and "StateError" in task.error and "newer version" in task.error
    assert name_at(bv, GET) is None
    assert sum("Nothing was changed" in text for _title, text, _icon in bn.MESSAGES) == 2


def test_apply_command_reports_a_damaged_state(settings):
    bv = make_view()
    bv.store_metadata(bn_adapter.STATE_KEY, "{bad")
    task = plugin.apply_command(bv)
    assert task.outcome == "done" and any("not valid JSON" in warning for warning in task.value.warnings)
    assert "not valid JSON" in bn.REPORTS[-1][1]


def test_remove_command_warns_when_a_record_stays(settings, monkeypatch):
    bv = make_view()
    plugin.apply_command(bv)
    monkeypatch.setattr(bv, "remove_metadata", lambda key: (_ for _ in ()).throw(RuntimeError("no")))
    task = plugin.remove_command(bv)
    assert task.outcome == "done" and task.value["metadata_kept"] == 2
    assert any("2 stored records could not be removed" in text for level, text in bn.LOG if level == "warn")
