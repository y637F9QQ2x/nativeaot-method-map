"""Binary Ninja glue: read the view into the core's image model and apply or remove method names."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from typing import Any, Callable

from binaryninja import Symbol, SymbolType, log_warn

from .core.classify import DEFAULT_FRAMEWORK_PREFIXES
from .core.errors import ParseError
from .core.image import Image, Segment
from .core.pipeline import AnalysisOptions, AnalysisResult, MethodName, analyze
from .core.report import ApplySummary, markdown, statistics, to_json

TITLE = "NativeAOT Method Map"
STATE_KEY = "nativeaot_method_map.state"
REPORT_KEY = "nativeaot_method_map.report"
#: Where a stored state that could not be read whole is kept (with ``.2``, ``.3``, ... when taken).
STATE_BACKUP_KEY = "nativeaot_method_map.state.unreadable"
MAX_STATE_BACKUPS = 64
STATE_VERSION = 1
COMMENT_PREFIX = "NativeAOT: "  # every comment this plugin writes starts with it
TAG_FRAMEWORK = "NativeAOT framework"
TAG_APP = "NativeAOT app"
TAG_ICONS = ((TAG_FRAMEWORK, "\u2699"), (TAG_APP, "\u2b50"))
TAG_MODES = ("none", "app", "all")
#: Most bytes read from the view (the sum of all readable segments).
MAX_READ_BYTES = 1 << 30
#: Names Binary Ninja generates for functions it could not name.
DEFAULT_NAME = re.compile(r"^(?:sub|j_sub)_[0-9a-fA-F]+$")
THUMB_ARCHITECTURES = ("thumb2", "thumb2eb", "armv7", "armv7eb")
#: An apply whose first this many methods all fail (none succeeded) is reverted whole: the view, not one
#: method, is the problem. Later failures only skip their method.
MAX_LEADING_FAILURES = 32
#: Addresses of failed methods listed in the warning.
MAX_FAILURE_EXAMPLES = 8

Progress = Callable[[str], None]


class Cancelled(Exception):
    """The user cancelled the background task; nothing was changed."""


class StateError(Exception):
    """The annotation record stored in the view cannot be used safely; nothing was changed."""


@dataclass
class Options:
    framework_prefixes: tuple[str, ...] = DEFAULT_FRAMEWORK_PREFIXES
    use_invoke_map: bool = True
    overwrite_names: bool = False
    create_functions: bool = True
    comments: bool = True
    tag_mode: str = "app"

    def analysis(self, clear_thumb_bit: bool = False) -> AnalysisOptions:
        return AnalysisOptions(self.framework_prefixes, self.use_invoke_map, True, clear_thumb_bit)


@dataclass
class Outcome:
    result: AnalysisResult
    summary: ApplySummary | None = None
    warnings: list[str] = field(default_factory=list)

    def markdown(self, view_name: str = "") -> str:
        text = markdown(self.result, self.summary, view_name)
        if self.warnings:
            text += "\n## View\n\n" + "".join(f"- {warning}\n" for warning in self.warnings)
        return text


def _noop(_message: str) -> None:
    return None


# reading
def _warn(warnings: list[str] | None, message: str) -> None:
    """Log ``message`` at warn level and add it to ``warnings`` (the report's View section)."""
    log_warn(f"{TITLE}: {message}")
    if warnings is not None:
        warnings.append(message)


def guarded(read: Callable[[], Any], fallback: Any, what: str, consequence: str,
            warnings: list[str] | None) -> Any:
    """``read()``, or ``fallback`` when it raises; the failure is logged at warn level and noted in ``warnings``.

    Every read of a Binary Ninja property whose failure must not end the whole analysis goes through here.
    """
    try:
        return read()
    except Exception as exc:  # noqa: BLE001 - one failing property is reported, never fatal
        _warn(warnings, f"{what} could not be read ({type(exc).__name__}: {exc}); {consequence}")
        return fallback


def pointer_size(bv: Any, warnings: list[str] | None = None) -> int:
    def read() -> int:
        arch = getattr(bv, "arch", None)
        return int(getattr(arch, "address_size", None) or getattr(bv, "address_size", None) or 8)

    return guarded(read, 8, "the view's pointer size", "8 bytes is assumed", warnings)


def _backed_length(segment: Any, start: int, length: int, warnings: list[str] | None = None) -> int:
    """How many of the ``length`` bytes from ``start`` the file backs; all of them when unknown."""
    data_length = guarded(lambda: getattr(segment, "data_length", None), None,
                          f"the backed length of the segment at {start:#x}",
                          "all of its bytes are taken as backed by the file", warnings)
    if not isinstance(data_length, int):
        return length
    return max(0, min(length, segment.start + data_length - start))


def read_segment(bv: Any, segment: Any, start: int, length: int, warnings: list[str]) -> bytes:
    """``length`` bytes from ``start``; bytes past the segment's backed data (such as .bss) read as zero.

    A read that fails or returns fewer bytes than the file backs is zero-filled too, but logged at warn
    level and noted in ``warnings``, so a damaged result is never presented as a clean one.
    """
    backed = _backed_length(segment, start, length, warnings)
    failure = ""
    try:
        data = bv.read(start, length)
    except Exception as exc:  # noqa: BLE001 - a failed read is reported, not fatal
        data, failure = b"", f" ({type(exc).__name__}: {exc})"
    data = bytes(data or b"")[:length]
    if len(data) < backed:
        _warn(warnings, f"reading {length} bytes at {start:#x} returned only {len(data)} of the {backed} bytes "
                        f"the file backs{failure}; the rest was read as zeros, so at least some methods may be "
                        "missing or the analysis may report malformed data")
    return data + bytes(length - len(data))


def build_image(bv: Any, progress: Progress = _noop) -> tuple[Image, list[str]]:
    """Every readable segment of ``bv`` (zero-filled past its backed data), capped at :data:`MAX_READ_BYTES`."""
    warnings: list[str] = []
    listed = []
    all_segments = guarded(lambda: list(bv.segments), [], "the view's segment list",
                           "no segment was read, so no methods can be named", warnings)
    for index, segment in enumerate(all_segments):
        # One segment whose properties cannot be read is skipped and reported; the others are still read.
        shape = guarded(lambda segment=segment: (int(segment.start), int(segment.end), bool(segment.readable),
                                                 bool(segment.executable)),
                        None, f"segment {index}", "it was skipped, so at least some methods may be missing", warnings)
        if shape is not None:
            listed.append((shape, segment))
    listed.sort(key=lambda item: item[0][0])
    segments = []
    total = 0
    covered = 0
    for (segment_start, segment_end, readable, executable), segment in listed:
        if not readable:
            continue
        start = max(segment_start, covered)  # an overlapping segment contributes only its new bytes
        length = segment_end - start
        if length <= 0:
            continue
        if total + length > MAX_READ_BYTES:
            _warn(warnings, f"the readable segments exceed {MAX_READ_BYTES} bytes; segments from "
                            f"{start:#x} on were not read, so at least some methods may be missing")
            break
        progress(f"reading segment {start:#x}")
        data = read_segment(bv, segment, start, length, warnings)
        segments.append(Segment(start, data, executable))
        total += length
        covered = segment_end
    image_base = guarded(lambda: getattr(bv, "image_base", None), None, "the view's image base",
                         "the view's start address is used instead", warnings)
    if not isinstance(image_base, int):
        image_base = guarded(lambda: int(bv.start), 0, "the view's start address",
                             "0 is used, so the RVAs in the export may be wrong", warnings)
    return Image(segments, pointer_size(bv, warnings), image_base), warnings


def analyze_view(bv: Any, options: Options, progress: Progress = _noop) -> Outcome:
    try:
        image, warnings = build_image(bv, progress)
    except ParseError as exc:
        result = AnalysisResult("error", message=f"The view could not be read as an image: {exc}.")
        return Outcome(result)
    arch_name = guarded(lambda: str(getattr(getattr(bv, "arch", None), "name", "") or ""), "",
                        "the view's architecture name", "Thumb entry points are not adjusted", warnings)
    result = analyze(image, options.analysis(arch_name in THUMB_ARCHITECTURES), progress)
    return Outcome(result, None, warnings)


# per-view state
@dataclass
class State:
    """The annotation record stored in a view.

    ``problem`` says why it could not be read whole (``""`` when it could); ``raw`` is the stored value,
    which is set aside under :data:`STATE_BACKUP_KEY` before it is ever replaced. A ``blocked`` state
    (written by a newer version of the plugin, or not readable at all) is never replaced or removed.
    """

    entries: dict[int, dict] = field(default_factory=dict)
    problem: str = ""
    raw: Any = None
    blocked: bool = False

    @property
    def damaged(self) -> bool:
        return bool(self.problem) and not self.blocked


def _valid_record(value: Any) -> bool:
    if not isinstance(value, dict) or not isinstance(value.get("name"), str):
        return False
    prior = value.get("prior")
    if prior is not None and not (isinstance(prior, dict) and isinstance(prior.get("name"), str)):
        return False
    return all(value.get(key) is None or isinstance(value.get(key), str) for key in ("comment", "tag"))


def read_state(bv: Any) -> State:
    """The stored annotation record; every way it can be unreadable is reported, never silently dropped."""
    try:
        raw = bv.query_metadata(STATE_KEY)
    except KeyError:  # Binary Ninja raises KeyError for absent metadata
        return State()
    except Exception as exc:  # noqa: BLE001 - unknown failure: nothing can be set aside, so nothing is touched
        return State(problem=f"the stored annotation record could not be read ({type(exc).__name__}: {exc})",
                     blocked=True)
    try:
        data = json.loads(raw) if isinstance(raw, (str, bytes, bytearray)) else raw
    except ValueError:
        return State(problem="the stored annotation record is not valid JSON", raw=raw)
    if not isinstance(data, dict):
        return State(problem="the stored annotation record is not a JSON object", raw=raw)
    version = data.get("version")
    if type(version) is not int:  # noqa: E721 - bool is an int subclass and is not a version
        return State(problem=f"the stored annotation record has an unknown version ({version!r})", raw=raw)
    if version > STATE_VERSION:
        return State(problem=f"the stored annotation record was written by a newer version of {TITLE} "
                             f"(record version {version}, this version reads {STATE_VERSION}); update the plugin",
                     raw=raw, blocked=True)
    if version != STATE_VERSION:
        return State(problem=f"the stored annotation record has an unknown version ({version!r})", raw=raw)
    stored = data.get("entries")
    if not isinstance(stored, dict):
        return State(problem="the stored annotation record has no list of entries", raw=raw)
    entries: dict[int, dict] = {}
    for key, value in stored.items():
        try:
            address = int(key, 16) if isinstance(key, str) else None
        except ValueError:
            address = None
        if address is not None and address >= 0 and _valid_record(value):
            entries[address] = value
    bad = len(stored) - len(entries)
    if bad:
        return State(entries, f"{bad} of {len(stored)} records in the stored annotation record are malformed", raw)
    return State(entries)


def load_state(bv: Any) -> dict[int, dict]:
    """The records :func:`read_state` could read: address to record (empty when none could be read)."""
    state = read_state(bv)
    return {} if state.blocked else state.entries


def usable_state(bv: Any, action: str, warnings: list[str] | None = None) -> State:
    """The stored state, checked before ``action`` changes anything.

    Raises :class:`StateError` when it must not be touched. A damaged state is set aside under
    :data:`STATE_BACKUP_KEY` (call :func:`preserve_state` inside the undo group) and reported here.
    """
    state = read_state(bv)
    if state.blocked:
        log_warn(f"{TITLE}: {state.problem}; {action} changed nothing")
        raise StateError(f"{state.problem}. {action} changed nothing, and the stored record was kept as it is.")
    if state.damaged:
        _warn(warnings, f"{state.problem}; the stored record is kept under the metadata key {STATE_BACKUP_KEY} "
                        f"(or a numbered key after it), and only the {len(state.entries)} readable records are used, "
                        "so earlier annotations without a readable record cannot be told apart from foreign ones "
                        "and earlier user names they replaced cannot be restored")
    return state


def preserve_state(bv: Any, state: State) -> None:
    """Keep a damaged stored state under a free backup key before it is replaced or removed."""
    if not state.damaged:
        return
    for index in range(1, MAX_STATE_BACKUPS + 1):
        key = STATE_BACKUP_KEY if index == 1 else f"{STATE_BACKUP_KEY}.{index}"
        try:
            bv.query_metadata(key)
        except KeyError:
            bv.store_metadata(key, state.raw)
            return
    raise StateError(f"{state.problem}, and all {MAX_STATE_BACKUPS} backup keys after {STATE_BACKUP_KEY} are "
                     "taken; remove old backups first. Nothing was changed.")


def _store_state(bv: Any, entries: dict[int, dict]) -> None:
    payload = {"version": STATE_VERSION, "entries": {f"{address:#x}": value for address, value in entries.items()}}
    bv.store_metadata(STATE_KEY, json.dumps(payload, separators=(",", ":")))


# applying
def _is_default(symbol: Any) -> bool:
    return symbol is None or bool(DEFAULT_NAME.match(symbol.name or ""))


def _comment(method: MethodName) -> str:
    parts = [COMMENT_PREFIX + method.signature, "framework" if method.framework else "app"]
    if method.assembly:
        parts.append(method.assembly)
    if method.hidden:
        parts.append("hidden from stack traces")
    if method.note:
        parts.append(method.note)
    text = parts[0] + " [" + "; ".join(parts[1:]) + "]"
    if method.aliases:
        text += "\nAlso at this address: " + ", ".join(method.aliases)
    return text


def _wanted_tag(method: MethodName, mode: str) -> str | None:
    if mode == "all":
        return TAG_FRAMEWORK if method.framework else TAG_APP
    if mode == "app" and not method.framework:
        return TAG_APP
    return None


def _ensure_tag_types(bv: Any) -> None:
    for name, icon in TAG_ICONS:
        if bv.get_tag_type(name) is None:
            bv.create_tag_type(name, icon)


def _count_unnamed(bv: Any, progress: Progress = _noop, warnings: list[str] | None = None) -> tuple[int, int]:
    """Functions in the view and how many still have a default name (only a statistic).

    A function whose symbol cannot be read is counted as named and reported, so the unnamed count is then a
    lower bound; the statistic never undoes the names that were applied.
    """
    total = unnamed = failed = 0
    first = ""
    functions = guarded(lambda: iter(bv.functions), iter(()), "the view's function list",
                        "the function counts in the report are 0", warnings)
    while True:
        if total % 4096 == 0:
            progress(f"counting unnamed functions ({total} so far)")
        try:
            function = next(functions)
        except StopIteration:
            break
        except Exception as exc:  # noqa: BLE001 - the statistic stops here and says so
            _warn(warnings, f"listing the view's functions failed after {total} ({type(exc).__name__}: {exc}); "
                            f"the report counts at least {total} functions")
            break
        total += 1
        try:
            default = _is_default(bv.get_symbol_at(function.start))
        except Exception as exc:  # noqa: BLE001 - one unreadable function does not end the count
            failed += 1
            first = first or f"{type(exc).__name__}: {exc}"
            continue
        unnamed += int(default)
    if failed:
        _warn(warnings, f"the symbol of {failed} functions could not be read ({first}); they were counted as named, "
                        f"so at least {unnamed} functions still have no name")
    return total, unnamed


def apply_names(bv: Any, result: AnalysisResult, options: Options, progress: Progress = _noop,
                warnings: list[str] | None = None) -> ApplySummary:
    """Apply ``result`` to ``bv`` as one undo step; on any exception every change is reverted.

    Problems with the stored annotation record are logged and added to ``warnings``; a record this
    version cannot safely replace raises :class:`StateError` before anything changes.
    """
    summary = ApplySummary()
    notes: list[str] = []
    stored = usable_state(bv, "Apply Method Names", notes)
    state = stored.entries
    undo = bv.begin_undo_actions()
    try:
        preserve_state(bv, stored)
        if options.tag_mode in ("app", "all"):
            try:
                _ensure_tag_types(bv)
            except Exception as exc:  # noqa: BLE001 - names and comments are still applied, without tags
                _warn(notes, f"the NativeAOT tag types could not be set up ({type(exc).__name__}: {exc}); "
                             "no tags were added")
                options = replace(options, tag_mode="none")
        failures = ApplyFailures(len(result.methods))
        for index, method in enumerate(result.methods):
            if index % 512 == 0:
                progress(f"naming functions ({index} of {len(result.methods)})")
            failures.run(method.address,
                         lambda method=method: _apply_one(bv, method, options, state, summary, stored.damaged))
        summary.failed_functions = failures.count
        failures.report(notes)
        _store_state(bv, state)
        summary.total_functions, summary.unnamed_functions = _count_unnamed(bv, progress, notes)
        report = markdown(result, summary)
        if notes:
            report += "\n## View\n\n" + "".join(f"- {note}\n" for note in notes)
        bv.store_metadata(REPORT_KEY, report)
    except BaseException:
        bv.revert_undo_actions(undo)
        raise
    finally:
        if warnings is not None:
            warnings.extend(notes)
    bv.commit_undo_actions(undo)
    return summary


class ApplyFailures:
    """Per-method failure handling for an apply: one method whose Binary Ninja call fails is skipped,
    counted and reported, and the others are still annotated.

    When the first :data:`MAX_LEADING_FAILURES` methods (or all of them, if fewer) fail and none
    succeeded, the problem is not one method but the view, so the first error is raised again and the
    whole apply is reverted. Cancellation always propagates.
    """

    __slots__ = ("total", "count", "attempted", "first", "examples", "_error")

    def __init__(self, total: int) -> None:
        self.total = total
        self.count = 0
        self.attempted = 0
        self.first = ""
        self.examples: list[str] = []
        self._error: Exception | None = None

    def run(self, address: int, apply_one: Callable[[], None]) -> None:
        self.attempted += 1
        try:
            apply_one()
        except Cancelled:
            raise
        except Exception as exc:  # noqa: BLE001 - one failing method is reported, never fatal by itself
            self.count += 1
            if self._error is None:
                self._error = exc
                self.first = f"{type(exc).__name__}: {exc}"
            if len(self.examples) < MAX_FAILURE_EXAMPLES:
                self.examples.append(f"{address:#x}")
            if self.count == self.attempted and self.attempted >= min(self.total, MAX_LEADING_FAILURES):
                raise exc

    def report(self, notes: list[str]) -> None:
        if self.count:
            _warn(notes, f"annotating {self.count} of {self.total} methods failed in Binary Ninja and they were "
                         f"skipped (first error: {self.first}; at {', '.join(self.examples)}"
                         f"{', ...' if self.count > len(self.examples) else ''}); a failed method may keep part "
                         "of its annotation (for example a name without its comment or tag), and a name it kept "
                         "is in the stored record, so Remove Annotations still removes it")


def _own_tags(bv: Any, address: int, types: tuple[str, ...], data: str) -> list[Any]:
    """User tags at ``address`` that this plugin added: one of ``types`` carrying ``data`` (the name)."""
    return [tag for tag in bv.get_tags_at(address, auto=False)
            if getattr(getattr(tag, "type", None), "name", None) in types and getattr(tag, "data", None) == data]


def _remove_own_tags(bv: Any, address: int, types: tuple[str, ...], data: str) -> int:
    """Remove only this plugin's tags at ``address`` (tags the user added of the same type stay)."""
    tags = _own_tags(bv, address, types, data)
    for tag in tags:
        bv.remove_user_data_tag(address, tag)
    return len(tags)


def _apply_one(bv: Any, method: MethodName, options: Options, state: dict[int, dict],
               summary: ApplySummary, recovering: bool = False) -> None:
    """Apply one method. ``recovering``: the stored record was damaged, so an annotation without a record
    that exactly matches what this plugin writes here (a user symbol, comment or tag) is taken as its own."""
    address = method.address
    previous = state.get(address)
    created_now = False
    if options.create_functions and bv.get_function_at(address) is None:
        created_now = bv.add_function(address) is not None
        summary.created_functions += int(created_now)
    created = created_now or bool(previous and previous.get("created"))
    symbol = bv.get_symbol_at(address)
    presumed = previous is None and recovering
    if presumed:  # no readable record: only an exact match of this plugin's own output counts as its own
        previous = {"name": method.symbol, "prior": None, "created": False, "comment": _comment(method),
                    "tag": None}
    ours = (previous is not None and symbol is not None and symbol.name == previous["name"]
            and not (presumed and symbol.auto))
    if ours:
        prior = previous.get("prior")
        if symbol.name == method.symbol:
            summary.already_named += 1
        else:
            bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, address, method.symbol))
            summary.named += 1
    elif _is_default(symbol) or options.overwrite_names:
        prior = None if _is_default(symbol) else {"name": symbol.name, "user": not symbol.auto}
        bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, address, method.symbol))
        summary.named += 1
    else:
        summary.kept_existing += 1
        return
    if method.framework:
        summary.framework += 1
    else:
        summary.app += 1
    old_tag = previous.get("tag") if previous else None
    # The record is kept from the moment the name is this plugin's, and it always lists what may still be
    # there (the earlier comment and tag until they are replaced), so a later step that fails leaves no
    # annotation that Remove Annotations cannot find.
    record = {"name": method.symbol, "prior": prior, "created": created,
              "comment": previous.get("comment") if previous else None, "tag": old_tag}
    state[address] = record
    existing = bv.get_comment_at(address) or ""
    own_comment = bool(previous and existing and existing == previous.get("comment"))
    if not own_comment:
        record["comment"] = None
    if options.comments:
        text = _comment(method)
        if not existing or own_comment:
            if existing != text:
                bv.set_comment_at(address, text)
            record["comment"] = text
            summary.comments += 1
        else:
            summary.comments_kept += 1
    elif own_comment:
        bv.set_comment_at(address, "")  # comments were turned off: remove the one this plugin wrote
        record["comment"] = None
    if old_tag:
        _remove_own_tags(bv, address, (old_tag,), previous["name"])
    if presumed:
        _remove_own_tags(bv, address, (TAG_APP, TAG_FRAMEWORK), method.symbol)
    record["tag"] = None
    tag = _wanted_tag(method, options.tag_mode)
    if tag is not None:
        bv.add_tag(address, tag, method.symbol, True)
        record["tag"] = tag
        summary.tags += 1


def remove_annotations(bv: Any, progress: Progress = _noop, warnings: list[str] | None = None) -> dict[str, int]:
    """Undo what :func:`apply_names` did (one undo step): names, comments and tags it still owns.

    Prior user names are restored; functions it created stay. A damaged stored record is kept under
    :data:`STATE_BACKUP_KEY`; one this version cannot read safely raises :class:`StateError` first.
    """
    stored = usable_state(bv, "Remove Annotations", warnings)
    state = stored.entries
    counts = {"names": 0, "restored": 0, "comments": 0, "tags": 0, "changed_since": 0}
    undo = bv.begin_undo_actions()
    try:
        preserve_state(bv, stored)
        for index, (address, record) in enumerate(sorted(state.items())):
            if index % 512 == 0:
                progress(f"removing annotations ({index} of {len(state)})")
            symbol = bv.get_symbol_at(address)
            if symbol is not None and symbol.name == record["name"]:
                bv.undefine_user_symbol(symbol)
                counts["names"] += 1
                prior = record.get("prior")
                if isinstance(prior, dict) and prior.get("user") and isinstance(prior.get("name"), str):
                    bv.define_user_symbol(Symbol(SymbolType.FunctionSymbol, address, prior["name"]))
                    counts["restored"] += 1
            else:
                counts["changed_since"] += 1
            comment = record.get("comment")
            if comment and bv.get_comment_at(address) == comment:
                bv.set_comment_at(address, "")
                counts["comments"] += 1
            tag = record.get("tag")
            if tag:
                counts["tags"] += _remove_own_tags(bv, address, (tag,), record["name"])
        for key in (STATE_KEY, REPORT_KEY):
            try:
                bv.remove_metadata(key)
            except KeyError:  # absent key: nothing to remove
                pass
            except Exception as exc:  # noqa: BLE001 - the names are already removed; report, do not undo
                counts["metadata_kept"] = counts.get("metadata_kept", 0) + 1  # only present on failure
                _warn(warnings, f"the stored record {key} could not be removed ({type(exc).__name__}: {exc}); "
                                "it stays in the view and a later Apply or Remove reads it again")
    except BaseException:
        bv.revert_undo_actions(undo)
        raise
    bv.commit_undo_actions(undo)
    return counts


# export
def export_json(outcome: Outcome, path: str) -> int:
    """Write the analysis as JSON to ``path``; returns the number of methods written."""
    text = to_json(outcome.result, outcome.summary, outcome.warnings)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return len(outcome.result.methods)


def summary_line(outcome: Outcome) -> str:
    result = outcome.result
    if not result.ok:
        return result.message
    stats = statistics(result, outcome.summary)
    line = (f"{stats['method_names']} method names ({stats['framework_methods']} framework, "
            f"{stats['app_methods']} app) from the {result.source} data")
    if outcome.summary is not None:
        line += (f"; {outcome.summary.named} functions named, {outcome.summary.kept_existing} existing names "
                 f"kept, {outcome.summary.created_functions} functions created")
    return line
