"""Coverage statistics, the Markdown report and the JSON export."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass

from .pipeline import STATUS_OK, AnalysisResult

FORMAT_NAME = "nativeaot-method-map"
FORMAT_VERSION = 1
#: Rows of the per-namespace and per-assembly tables in the Markdown report.
TOP_ROWS = 25


@dataclass
class ApplySummary:
    """What applying the names to a view did (filled in by the Binary Ninja adapter)."""

    total_functions: int = 0
    named: int = 0
    already_named: int = 0
    kept_existing: int = 0
    created_functions: int = 0
    comments: int = 0
    comments_kept: int = 0
    tags: int = 0
    unnamed_functions: int = 0
    framework: int = 0
    app: int = 0
    #: Methods whose annotation failed in Binary Ninja part way or whole (skipped and listed as a warning).
    failed_functions: int = 0


def statistics(result: AnalysisResult, summary: ApplySummary | None = None) -> dict:
    framework = sum(1 for method in result.methods if method.framework)
    stats = {
        "source": result.source,
        "entries": result.entries,
        "entries_truncated": result.entries_truncated,
        "method_names": len(result.methods),
        "framework_methods": framework,
        "app_methods": len(result.methods) - framework,
        "folded_addresses": result.folded,
        "hidden_without_name": result.hidden_unnamed,
        "undecodable": result.undecodable,
        "outside_code": result.outside_code,
        "truncated_names": result.truncated_names,
        "invoke_without_metadata": result.invoke_without_metadata,
        "invoke_without_entrypoint": result.invoke_without_entrypoint,
        "ambiguous_owner": result.ambiguous,
        "owner_conflicts": result.owner_conflicts,
        "aliases_not_listed": result.aliases_dropped,
        "virtual_invoke_entries": result.virtual_invoke_entries,
    }
    if summary is not None:
        stats["applied"] = asdict(summary)
    return stats


def _cell(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


def markdown(result: AnalysisResult, summary: ApplySummary | None = None, view_name: str = "") -> str:
    lines = ["# NativeAOT Method Map" + (f": {_cell(view_name)}" if view_name else ""), "", result.message, ""]
    header = result.header
    if header is not None:
        layout = header.layout
        lines += ["## RTR header", "",
                  f"- Address: `{header.address:#x}`",
                  f"- Version: {header.version}" + (f" ({layout.runtime})" if layout else " (not supported)"),
                  f"- Sections: {len(header.rows)}", ""]
        if result.headers_found > 1:
            lines += [f"{result.headers_found} valid headers were found; the first was used.", ""]
        lines += ["| Id | Section | Start | Size |", "| ---: | --- | --- | ---: |"]
        for row in header.rows:
            size = "" if row.size is None else str(row.size)
            lines.append(f"| {row.section_id} | {row.name} | `{row.start:#x}` | {size} |")
        lines.append("")
    if result.status == STATUS_OK:
        stats = statistics(result, summary)
        entries = str(stats["entries"])
        if result.entries_truncated:
            entries = f"{entries} read (entry limit; more exist, see the warnings)"
        lines += ["## Coverage", "", "| Measure | Count |", "| --- | ---: |",
                  f"| Map entries ({result.source}) | {entries} |",
                  f"| Named entry points | {stats['method_names']} |",
                  f"| Framework methods | {stats['framework_methods']} |",
                  f"| App methods | {stats['app_methods']} |",
                  f"| Addresses with more than one name (folded code) | {stats['folded_addresses']} |",
                  f"| Folded names not listed (per-address limit) | {stats['aliases_not_listed']} |",
                  f"| Hidden entries without a name | {stats['hidden_without_name']} |",
                  f"| Entries that could not be decoded | {stats['undecodable']} |",
                  f"| Entry points outside code | {stats['outside_code']} |",
                  f"| Names shortened to the length limit | {stats['truncated_names']} |"]
        if result.source == "invokemap":
            lines += [f"| Invoke map entries without a metadata handle | {stats['invoke_without_metadata']} |",
                      f"| Invoke map entries without an entry point | {stats['invoke_without_entrypoint']} |",
                      f"| Invoke map entries whose declaring type is ambiguous | {stats['ambiguous_owner']} |",
                      f"| Invoke map entries whose type map owner does not declare them | "
                      f"{stats['owner_conflicts']} |"]
        if result.virtual_invoke_entries is not None:
            lines.append(f"| Virtual invoke map entries (no entry points) | {result.virtual_invoke_entries} |")
        lines.append("")
        if summary is not None:
            lines += ["## Applied to the view", "", "| Measure | Count |", "| --- | ---: |",
                      f"| Functions in the view | {summary.total_functions} |",
                      f"| Functions named now | {summary.named} |",
                      f"| Already named by this plugin | {summary.already_named} |",
                      f"| Existing names kept | {summary.kept_existing} |",
                      f"| Functions created | {summary.created_functions} |",
                      f"| Framework / app names applied | {summary.framework} / {summary.app} |",
                      f"| Comments written | {summary.comments} |",
                      f"| Existing comments kept | {summary.comments_kept} |",
                      f"| Tags added | {summary.tags} |",
                      f"| Methods whose annotation failed (see View) | {summary.failed_functions} |",
                      f"| Functions still without a name | {summary.unnamed_functions} |", ""]
        lines += _top_table("Namespaces", Counter(method.namespace or "(global)" for method in result.methods))
        lines += _top_table("Assemblies", Counter(method.assembly or "(unknown)" for method in result.methods))
    if result.warnings:
        lines += ["## Warnings", ""] + [f"- {_cell(warning)}" for warning in result.warnings] + [""]
    return "\n".join(lines).rstrip() + "\n"


def _top_table(title: str, counts: Counter) -> list[str]:
    lines = [f"## {title}", "", "| Name | Methods |", "| --- | ---: |"]
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    for name, count in ranked[:TOP_ROWS]:
        lines.append(f"| {_cell(name)} | {count} |")
    if len(ranked) > TOP_ROWS:
        rest = sum(count for _, count in ranked[TOP_ROWS:])
        lines.append(f"| {len(ranked) - TOP_ROWS} more not listed | {rest} |")
    return lines + [""]


def to_dict(result: AnalysisResult, summary: ApplySummary | None = None,
            view_warnings: list[str] | tuple[str, ...] = ()) -> dict:
    """The JSON export. ``view_warnings`` are problems reading the view (failed reads, the stored record)."""
    header = result.header
    return {
        "format": FORMAT_NAME,
        "format_version": FORMAT_VERSION,
        "status": result.status,
        "message": result.message,
        "image_base": result.image_base,
        "rtr": None if header is None else {
            "address": header.address,
            "major": header.major,
            "minor": header.minor,
            "runtime": header.layout.runtime if header.layout else None,
            "sections": [{"id": row.section_id, "name": row.name, "start": row.start, "size": row.size}
                         for row in header.rows],
        },
        "statistics": statistics(result, summary),
        "warnings": list(result.warnings),
        "view_warnings": list(view_warnings),
        "methods": [{
            "address": method.address,
            "rva": method.address - result.image_base,
            "name": method.symbol,
            "signature": method.signature,
            "namespace": method.namespace,
            "assembly": method.assembly,
            "kind": "framework" if method.framework else "app",
            "source": method.source,
            "hidden": method.hidden,
            "note": method.note,
            "aliases": list(method.aliases),
        } for method in result.methods],
    }


def to_json(result: AnalysisResult, summary: ApplySummary | None = None,
            view_warnings: list[str] | tuple[str, ...] = ()) -> str:
    return json.dumps(to_dict(result, summary, view_warnings), indent=1, ensure_ascii=False) + "\n"
