"""Coverage statistics, the Markdown report and the JSON export."""

from __future__ import annotations

import json

from invoke_sample import invoke_image
from naot_builder import CODE_BASE, core_image, sample_image

from nativeaot_method_map.core import report
from nativeaot_method_map.core.image import Image, Segment
from nativeaot_method_map.core.pipeline import AnalysisResult, MethodName, analyze
from nativeaot_method_map.core.report import ApplySummary, markdown, statistics, to_dict, to_json
from nativeaot_method_map.core.rtr import layout_for


def _result():
    built, _ = sample_image(layout_for(16))
    return analyze(core_image(built))


def test_statistics():
    result = _result()
    stats = statistics(result)
    assert stats["method_names"] == 5 and stats["framework_methods"] == 1 and stats["app_methods"] == 4
    assert stats["source"] == "stacktrace" and "applied" not in stats
    summary = ApplySummary(total_functions=9, named=5)
    assert statistics(result, summary)["applied"]["total_functions"] == 9


def test_markdown_for_a_named_image():
    result = _result()
    text = markdown(result, ApplySummary(total_functions=7, named=4, kept_existing=1, unnamed_functions=2),
                    "app|x.exe")
    assert text.startswith("# NativeAOT Method Map: app\\|x.exe\n")
    for expected in ("## RTR header", "16.0 (.NET 10)", "| 327 | BlobIdStackTraceMethodRvaToTokenMapping |",
                     "## Coverage", "| Named entry points | 5 |", "| App methods | 4 |", "## Applied to the view",
                     "| Functions in the view | 7 |", "| Existing names kept | 1 |",
                     "| Functions still without a name | 2 |", "## Namespaces", "| Demo.App | 4 |",
                     "## Assemblies", "| aotapp | 4 |"):
        assert expected in text, expected
    assert "## Warnings" not in text and "InvokeMap" not in text


def test_markdown_for_the_invoke_map_and_warnings():
    built, _ = invoke_image(layout_for(9))
    result = analyze(core_image(built))
    text = markdown(result)
    assert "| Invoke map entries without a metadata handle | 1 |" in text
    assert "| Invoke map entries whose declaring type is ambiguous | 2 |" in text
    assert "| Virtual invoke map entries (no entry points) | 2 |" in text
    assert "## Warnings" in text and "## Applied to the view" not in text


def test_markdown_without_a_header_or_with_many_namespaces(monkeypatch):
    result = analyze(Image([Segment(0x1000, bytes(32))], 8, 0x1000))
    text = markdown(result)
    assert "## RTR header" not in text and "## Coverage" not in text and result.message in text
    many = _result()
    many.headers_found = 2
    many.methods = [MethodName(CODE_BASE + i, f"N{i}.T::M", "", f"N{i}", "", False, "stacktrace")
                    for i in range(report.TOP_ROWS + 3)]
    text = markdown(many)
    assert "| 3 more not listed | 3 |" in text and "2 valid headers were found" in text


def test_unsupported_header_in_the_report():
    result = _result()
    result.status = "unsupported_version"
    result.header = type(result.header)(result.header.address, 99, 0, 0, result.header.rows)
    text = markdown(result)
    assert "99.0 (not supported)" in text and "## Coverage" not in text


def test_json_export():
    result = _result()
    data = json.loads(to_json(result, ApplySummary(named=5)))
    assert data["format"] == "nativeaot-method-map" and data["format_version"] == 1
    assert data["status"] == "ok" and data["rtr"]["major"] == 16 and data["rtr"]["runtime"] == ".NET 10"
    assert data["statistics"]["applied"]["named"] == 5
    first = data["methods"][0]
    assert first["name"] == "Demo.App.Box`1::Get" and first["rva"] == CODE_BASE + 0x10 - 0x140000000
    assert first["kind"] == "app" and data["methods"][-1]["kind"] == "framework"
    assert data["methods"][-1]["hidden"] is True
    empty = to_dict(AnalysisResult("no_header", message="none"))
    assert empty["rtr"] is None and empty["methods"] == []
    unsupported = _result()
    unsupported.header = type(unsupported.header)(unsupported.header.address, 99, 0, 0, ())
    assert to_dict(unsupported)["rtr"]["runtime"] is None
