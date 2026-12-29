"""Binary Ninja registration: settings and the NativeAOT Method Map commands."""

from __future__ import annotations

import json
from typing import Any, Callable

import binaryninja
from binaryninja import BackgroundTaskThread, PluginCommand, Settings, log_error, log_info, log_warn

from . import bn_adapter
from .core.classify import DEFAULT_FRAMEWORK_PREFIXES, normalize_prefixes

TITLE = bn_adapter.TITLE
SETTINGS_GROUP = "nativeaot_method_map"
PREFIXES_KEY = f"{SETTINGS_GROUP}.frameworkPrefixes"
OVERWRITE_KEY = f"{SETTINGS_GROUP}.overwriteNames"
CREATE_KEY = f"{SETTINGS_GROUP}.createFunctions"
COMMENTS_KEY = f"{SETTINGS_GROUP}.comments"
TAGS_KEY = f"{SETTINGS_GROUP}.tagMode"
INVOKE_MAP_KEY = f"{SETTINGS_GROUP}.useInvokeMap"

SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (PREFIXES_KEY, {
        "title": "Framework Prefixes",
        "type": "array",
        "elementType": "string",
        "default": list(DEFAULT_FRAMEWORK_PREFIXES),
        "description": "A method is framework code when its namespace or assembly name equals one of these prefixes "
                       "or starts with one followed by a dot; every other method is app code.",
    }),
    (OVERWRITE_KEY, {
        "title": "Replace Existing Names",
        "type": "boolean",
        "default": False,
        "description": "Rename functions that already have a name other than Binary Ninja's default sub_ name "
                       "(user names, names from debug information or other plugins). Off: such names are kept.",
    }),
    (CREATE_KEY, {
        "title": "Create Missing Functions",
        "type": "boolean",
        "default": True,
        "description": "Create a function at a method entry point that Binary Ninja's analysis did not find.",
    }),
    (COMMENTS_KEY, {
        "title": "Write Signature Comments",
        "type": "boolean",
        "default": True,
        "description": "Comment each named entry point with the method's stack-trace signature, its framework or "
                       "app kind and its assembly. Existing comments not written by this plugin are kept.",
    }),
    (TAGS_KEY, {
        "title": "Tag Methods",
        "type": "string",
        "default": "app",
        "enum": list(bn_adapter.TAG_MODES),
        "enumDescriptions": [
            "Add no tags.",
            "Tag app methods only (tag type 'NativeAOT app').",
            "Tag every named method ('NativeAOT app' or 'NativeAOT framework').",
        ],
        "description": "Which named methods get a tag.",
    }),
    (INVOKE_MAP_KEY, {
        "title": "Use InvokeMap Fallback",
        "type": "boolean",
        "default": True,
        "description": "When the image has no stack trace method map entries, name the reflection-invokable "
                       "methods from the InvokeMap instead (partial coverage, marked in the comments).",
    }),
)

_REGISTERED = False


def _is_valid(bv: Any) -> bool:
    try:
        return bv is not None and bv.arch is not None
    except Exception:  # noqa: BLE001 - a broken view is simply not usable
        return False


def _register_settings() -> None:
    settings = Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        # Binary Ninja returns False for a key that is already registered (a second install of the plugin).
        if not settings.register_setting(key, json.dumps(properties)) and not settings.contains(key):
            log_warn(f"{TITLE}: could not register setting {key}")


def load_options(bv: Any = None) -> bn_adapter.Options:
    """Options from the current settings, falling back to the defaults for anything unreadable."""
    defaults = bn_adapter.Options()
    settings = Settings()

    def read(getter: str, key: str, fallback: Any) -> Any:
        try:
            return getattr(settings, getter)(key, bv)
        except Exception:  # noqa: BLE001 - unregistered key or wrong type: the default
            return fallback

    prefixes = normalize_prefixes(read("get_string_list", PREFIXES_KEY, defaults.framework_prefixes))
    tag_mode = str(read("get_string", TAGS_KEY, defaults.tag_mode))
    return bn_adapter.Options(
        framework_prefixes=prefixes,
        use_invoke_map=bool(read("get_bool", INVOKE_MAP_KEY, defaults.use_invoke_map)),
        overwrite_names=bool(read("get_bool", OVERWRITE_KEY, defaults.overwrite_names)),
        create_functions=bool(read("get_bool", CREATE_KEY, defaults.create_functions)),
        comments=bool(read("get_bool", COMMENTS_KEY, defaults.comments)),
        tag_mode=tag_mode if tag_mode in bn_adapter.TAG_MODES else defaults.tag_mode,
    )


def _view_name(bv: Any) -> str:
    try:
        return str(bv.file.filename).replace("\\", "/").rsplit("/", 1)[-1]
    except Exception:  # noqa: BLE001
        return ""


Job = Callable[[bn_adapter.Progress], Any]


class Task(BackgroundTaskThread):
    """Runs one job off the UI thread with progress; it can be cancelled from Binary Ninja's task list.

    ``outcome`` is ``"done"``, ``"cancelled"`` or ``"failed"``; ``value`` is what the job returned.
    """

    def __init__(self, label: str, job: Job, done: Callable[[Any], None]) -> None:
        BackgroundTaskThread.__init__(self, f"{TITLE}: {label}...", True)
        self.label = label
        self.job = job
        self.done = done
        self.value: Any = None
        self.error: str | None = None
        self.outcome: str | None = None

    def _step(self, message: str) -> None:
        if self.cancelled:
            raise bn_adapter.Cancelled("cancelled")
        self.progress = f"{TITLE}: {message}"

    def run(self) -> None:
        try:
            self._step(self.label)
            self.value = self.job(self._step)
        except bn_adapter.Cancelled:
            self.outcome = "cancelled"
            log_info(f"{TITLE}: {self.label} cancelled; nothing was changed")
            return
        except Exception as exc:  # noqa: BLE001 - never let the worker thread die silently
            self.outcome = "failed"
            self.error = f"{type(exc).__name__}: {exc}"
            log_error(f"{TITLE}: {self.label} failed: {self.error}")
            binaryninja.show_message_box(TITLE, f"{self.label} failed: {self.error}\n\nNothing was changed.",
                                         binaryninja.MessageBoxButtonSet.OKButtonSet,
                                         binaryninja.MessageBoxIcon.ErrorIcon)
            return
        self.outcome = "done"
        self.done(self.value)


def _show(bv: Any, outcome: bn_adapter.Outcome) -> None:
    text = outcome.markdown(_view_name(bv))
    binaryninja.show_markdown_report(f"{TITLE}: {_view_name(bv)}", text, text)


def _log_outcome(outcome: bn_adapter.Outcome) -> None:
    result = outcome.result
    line = f"{TITLE}: {bn_adapter.summary_line(outcome)}"
    if result.ok:
        log_info(line)
    else:
        log_warn(line)
    for warning in result.warnings:
        log_warn(f"{TITLE}: {warning}")
    # outcome.warnings (reading the view, the stored record) were logged at warn level where they arose.


def apply_command(bv: Any) -> Task:
    """Name the view's NativeAOT methods (one undo step) and show the report."""
    options = load_options(bv)

    def job(progress: bn_adapter.Progress) -> bn_adapter.Outcome:
        outcome = bn_adapter.analyze_view(bv, options, progress)
        if outcome.result.ok:
            outcome.summary = bn_adapter.apply_names(bv, outcome.result, options, progress, outcome.warnings)
        return outcome

    def done(outcome: bn_adapter.Outcome) -> None:
        _log_outcome(outcome)
        _show(bv, outcome)

    task = Task("naming methods", job, done)
    task.start()
    return task


def report_command(bv: Any) -> Task:
    """Analyze without changing the view and show the report."""
    options = load_options(bv)

    def done(outcome: bn_adapter.Outcome) -> None:
        _log_outcome(outcome)
        _show(bv, outcome)

    task = Task("analyzing", lambda progress: bn_adapter.analyze_view(bv, options, progress), done)
    task.start()
    return task


def _path(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value).strip()
    return text or None


def export_command(bv: Any) -> Task | None:
    """Analyze without changing the view and write every method name to a JSON file."""
    path = _path(binaryninja.get_save_filename_input("Export method names as JSON", "*.json",
                                                     (_view_name(bv) or "methods") + ".methods.json"))
    if path is None:
        return None
    options = load_options(bv)

    def job(progress: bn_adapter.Progress) -> tuple[bn_adapter.Outcome, int]:
        outcome = bn_adapter.analyze_view(bv, options, progress)
        return outcome, bn_adapter.export_json(outcome, path)

    def done(value: tuple[bn_adapter.Outcome, int]) -> None:
        outcome, count = value
        _log_outcome(outcome)
        log_info(f"{TITLE}: wrote {count} methods to {path}")

    task = Task("exporting JSON", job, done)
    task.start()
    return task


def remove_command(bv: Any) -> Task:
    """Remove the names, comments and tags this plugin applied (one undo step)."""

    def done(counts: dict[str, int]) -> None:
        log_info(f"{TITLE}: removed {counts['names']} names ({counts['restored']} earlier user names restored), "
                 f"{counts['comments']} comments and {counts['tags']} tags")
        if counts["changed_since"]:
            log_warn(f"{TITLE}: {counts['changed_since']} names were changed after they were applied and were kept")
        if counts.get("metadata_kept"):
            log_warn(f"{TITLE}: {counts['metadata_kept']} stored records could not be removed; see the warnings above")

    # Problems with the stored record are logged at warn level by the adapter itself.
    task = Task("removing annotations", lambda progress: bn_adapter.remove_annotations(bv, progress), done)
    task.start()
    return task


COMMANDS: tuple[tuple[str, str, Callable[[Any], Any]], ...] = (
    ("Apply Method Names",
     "Name .NET NativeAOT methods from the image's stack trace method map (one undo step).", apply_command),
    ("Show Report",
     "Analyze the NativeAOT metadata without changing the view and show the coverage report.", report_command),
    ("Export JSON...",
     "Write every recovered NativeAOT method name, address and signature to a JSON file.", export_command),
    ("Remove Annotations",
     "Remove the names, comments and tags NativeAOT Method Map applied, restoring earlier user names.",
     remove_command),
)


def register() -> bool:
    """Register settings and commands once; later calls return False and do nothing."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _register_settings()
    for name, description, action in COMMANDS:
        PluginCommand.register(f"{TITLE}\\{name}", description, action, _is_valid)
    _REGISTERED = True
    return True
