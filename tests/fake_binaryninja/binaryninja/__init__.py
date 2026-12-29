"""Minimal stand-in for the Binary Ninja Python API, used only by the tests.

Only the names NativeAOT Method Map (and its tests) touch exist here. This stand-in was written for
this repository and contains no Binary Ninja code: it mirrors only the public interface (class,
function and parameter names and enum values) of the Binary Ninja Python API, which Vector 35
publishes under the MIT license in binaryninja-api, so that the plugin can be tested without Binary
Ninja. ``tests/test_api_conformance.py`` checks that interface against a local installation when one
is available. State the tests inspect (registered commands, settings, log lines, prompts, started
tasks) is recorded on module-level lists and classes; :func:`_reset` clears it.
"""

from __future__ import annotations

import copy
import enum
import json
import sys
import types as _types
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

__version__ = "6.0.0-fake"
IS_FAKE = True
FAKE = True

# logging

LOG: List[Tuple[str, str]] = []


def log_debug(text: Any, logger: str = "") -> None:
    LOG.append(("debug", str(text)))


def log_info(text: Any, logger: str = "") -> None:
    LOG.append(("info", str(text)))


def log_warn(text: Any, logger: str = "") -> None:
    LOG.append(("warn", str(text)))


def log_error(text: Any, logger: str = "") -> None:
    LOG.append(("error", str(text)))


# enums: the members used here, with the numeric values of the public API (binaryninja.enums)


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SegmentFlag(enum.IntFlag):
    SegmentExecutable = 1
    SegmentWritable = 2
    SegmentReadable = 4
    SegmentContainsData = 8
    SegmentContainsCode = 0x10
    SegmentDenyWrite = 0x20
    SegmentDenyExecute = 0x40


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 0x10


# settings

_SETTING_TYPES = {"array": list, "boolean": bool, "number": (int, float), "string": str, "object": dict}
_ALLOWED_PROPERTIES = {
    "title", "type", "elementType", "sorted", "isSerialized", "enum", "enumDescriptions", "minValue", "maxValue",
    "precision", "default", "aliases", "description", "ignore", "message", "readOnly", "optional", "hidden",
    "requiresRestart", "uiSelectionAction",
}


class Settings:
    """Dictionary-backed settings that validate registrations like the core schema.

    Like the real default ``Settings()`` instance, every instance shares one store.
    """

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[Tuple[str, str]] = []

    def __init__(self, instance_id: str = "default", handle: Any = None) -> None:
        self._instance_id = instance_id

    def register_group(self, group: str, title: str) -> bool:
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        try:
            props = json.loads(properties)
        except ValueError:
            Settings.rejected.append((key, "invalid JSON"))
            return False
        problem = self._validate(key, props)
        if problem:
            Settings.rejected.append((key, problem))
            return False
        if key in Settings.schema:
            return False  # a key is registered once; later calls return False
        Settings.schema[key] = props
        return True

    @staticmethod
    def _validate(key: str, props: Any) -> Optional[str]:
        if not isinstance(props, dict):
            return "properties must be an object"
        if "." not in key or key.split(".", 1)[0] not in Settings.groups:
            return "unknown group"
        for required in ("title", "type", "description"):
            if not isinstance(props.get(required), str) or not props[required]:
                return f"missing {required}"
        if props["type"] not in _SETTING_TYPES:
            return "bad type"
        unknown = set(props) - _ALLOWED_PROPERTIES
        if unknown:
            return f"unknown properties {sorted(unknown)}"
        if "default" not in props:
            return "missing default"
        default = props["default"]
        expected = _SETTING_TYPES[props["type"]]
        if (isinstance(default, bool) and props["type"] != "boolean") or not isinstance(default, expected):
            return "default has the wrong type"
        if props["type"] == "array":
            if props.get("elementType") != "string" or not all(isinstance(item, str) for item in default):
                return "arrays must be string arrays with elementType string"
        if "enum" in props and default not in props["enum"]:
            return "default is not one of the enum values"
        return None

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str) -> Any:
        if key not in Settings.schema:
            raise KeyError(f"setting {key!r} is not registered")
        return copy.deepcopy(Settings.values.get(key, Settings.schema[key].get("default")))

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return [str(item) for item in self._get(key)]

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None,
                 scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value))

    def set_string(self, key: str, value: str, resource: Any = None,
                   scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value))

    def set_string_list(self, key: str, value: List[str], resource: Any = None,
                        scope: SettingsScope = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    @classmethod
    def _reset(cls) -> None:
        cls.groups = {}
        cls.schema = {}
        cls.values = {}
        cls.rejected = []


# plugin commands and background tasks


@dataclass
class RegisteredCommand:
    kind: str
    name: str
    description: str
    action: Callable[..., Any]
    is_valid: Optional[Callable[..., bool]]


class PluginCommand:
    registered: List[RegisteredCommand] = []

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any],
                 is_valid: Optional[Callable[..., bool]] = None) -> None:
        if not callable(action) or (is_valid is not None and not callable(is_valid)):
            raise TypeError("action and is_valid must be callable")
        cls.registered.append(RegisteredCommand("view", name, description, action, is_valid))

    @classmethod
    def _reset(cls) -> None:
        cls.registered = []


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress = initial_progress_text
        self._can_cancel = can_cancel
        self._cancelled = False
        self._finished = False

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        BackgroundTaskThread.progress_log.append(self._progress)
        hook = BackgroundTaskThread.cancel_after
        if hook is not None and len(BackgroundTaskThread.progress_log) >= hook:
            self._cancelled = True

    @property
    def can_cancel(self) -> bool:
        return self._can_cancel

    @property
    def finished(self) -> bool:
        return self._finished

    def finish(self) -> None:
        self._finished = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def cancel(self) -> None:
        self._cancelled = True


class BackgroundTaskThread(BackgroundTask):
    """Runs ``run()`` synchronously inside ``start()`` (then ``finish()``, like the real thread).

    Tests set ``cancel_after`` to N to make the task report cancellation after N progress updates.
    """

    started: List["BackgroundTaskThread"] = []
    progress_log: List[str] = []
    cancel_after: Optional[int] = None

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass

    @classmethod
    def _reset(cls) -> None:
        cls.started = []
        cls.progress_log = []
        cls.cancel_after = None


# interaction (scripted answers)

RESPONSES: Dict[str, List[Any]] = {}
PROMPTS: List[Tuple[str, str]] = []
MESSAGES: List[Tuple[str, str, Any]] = []
REPORTS: List[Tuple[str, str, str]] = []


def queue_response(kind: str, value: Any) -> None:
    RESPONSES.setdefault(kind, []).append(value)


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    PROMPTS.append(("save_filename", prompt))
    queue = RESPONSES.get("save_filename")
    return queue.pop(0) if queue else None


def show_message_box(title: str, text: str, buttons: Any = MessageBoxButtonSet.OKButtonSet,
                     icon: Any = MessageBoxIcon.InformationIcon) -> Any:
    MESSAGES.append((title, text, icon))
    return MessageBoxButtonResult.OKButton


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    REPORTS.append((title, contents, plaintext))


interaction = _types.ModuleType("binaryninja.interaction")
for _name in ("get_save_filename_input", "show_message_box", "show_markdown_report"):
    setattr(interaction, _name, globals()[_name])
sys.modules["binaryninja.interaction"] = interaction

# architectures, symbols, functions, tags


class Architecture:
    def __init__(self, name: str = "x86_64", address_size: int = 8) -> None:
        self.name = name
        self.address_size = address_size

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class CoreSymbol:
    def __init__(self, sym_type: SymbolType, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0, auto: bool = False) -> None:
        self._type = sym_type
        self._address = addr
        self._name = short_name
        self._auto = auto

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def address(self) -> int:
        return self._address

    @property
    def name(self) -> str:
        return self._name

    @property
    def short_name(self) -> str:
        return self._name

    @property
    def full_name(self) -> str:
        return self._name

    @property
    def raw_name(self) -> str:
        return self._name

    @property
    def auto(self) -> bool:
        return self._auto

    def __repr__(self) -> str:
        return f"<sym {self._name} @ {self._address:#x}{' auto' if self._auto else ''}>"


class Symbol(CoreSymbol):
    """User-constructed symbol (``auto`` is False, as for symbols defined with define_user_symbol)."""

    def __init__(self, sym_type: Any, addr: int, short_name: str, full_name: Optional[str] = None,
                 raw_name: Optional[str] = None, binding: Any = None, namespace: Any = None,
                 ordinal: int = 0) -> None:
        if isinstance(sym_type, str):
            sym_type = SymbolType[sym_type]
        CoreSymbol.__init__(self, sym_type, addr, short_name, full_name, raw_name, binding, namespace, ordinal)


class Function:
    def __init__(self, view: "BinaryView", start: int) -> None:
        self._view = view
        self._start = start

    @property
    def start(self) -> int:
        return self._start

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def name(self) -> str:
        symbol = self._view.get_symbol_at(self._start)
        return symbol.name if symbol is not None else f"sub_{self._start:x}"

    @property
    def symbol(self) -> CoreSymbol:
        symbol = self._view.get_symbol_at(self._start)
        return symbol if symbol is not None else CoreSymbol(SymbolType.FunctionSymbol, self._start,
                                                            f"sub_{self._start:x}", auto=True)


class TagType:
    def __init__(self, name: str, icon: str) -> None:
        self.name = name
        self.icon = icon


class Tag:
    def __init__(self, tag_type: TagType, data: str) -> None:
        self.type = tag_type
        self.data = data


class Segment:
    def __init__(self, start: int, length: int, flags: int = SegmentFlag.SegmentReadable,
                 data_length: Optional[int] = None) -> None:
        self._start = start
        self._length = length
        self._flags = int(flags)
        self._data_length = length if data_length is None else data_length

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + self._length

    @property
    def length(self) -> int:
        return self._length

    @property
    def data_length(self) -> int:
        """Bytes backed by the file; the rest of the segment (such as .bss) reads as nothing here."""
        return self._data_length

    @property
    def readable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentReadable)

    @property
    def writable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentWritable)

    @property
    def executable(self) -> bool:
        return bool(self._flags & SegmentFlag.SegmentExecutable)


class FileMetadata:
    def __init__(self, filename: str = "sample.exe") -> None:
        self.filename = filename


# the binary view


class BinaryView:
    """A sparse address space with segments, symbols, functions, comments, tags, metadata and undo.

    Every user-level change is journaled so ``revert_undo_actions`` restores the earlier state, and
    ``undo_groups`` records the committed groups.
    """

    def __init__(self, segments: Optional[List[Tuple[int, bytes, int]]] = None, *, image_base: int = 0,
                 arch: Optional[Architecture] = None, filename: str = "sample.exe",
                 short_reads: bool = False) -> None:
        self.arch = arch if arch is not None else Architecture()
        self.file = FileMetadata(filename)
        self._segments: List[Segment] = []
        self._data: Dict[int, bytes] = {}
        for start, data, flags in segments or []:
            # ``short_reads`` models segments whose second half is not backed by the file (like .bss).
            self._segments.append(Segment(start, len(data), flags, len(data) // 2 if short_reads else None))
            self._data[start] = bytes(data)
        self.image_base = image_base
        self.short_reads = short_reads
        self._auto_symbols: Dict[int, CoreSymbol] = {}
        self._user_symbols: Dict[int, CoreSymbol] = {}
        self._functions: Dict[int, Function] = {}
        self._comments: Dict[int, str] = {}
        self._tag_types: Dict[str, TagType] = {}
        self._tags: Dict[int, List[Tag]] = {}
        self._metadata: Dict[str, Any] = {}
        self._undo_open: Optional[str] = None
        self._snapshot: Any = None
        self.undo_groups: List[str] = []
        self.reverted: int = 0
        self.fail_on: Optional[str] = None
        self.reads: List[Tuple[int, int]] = []

    # layout
    @property
    def start(self) -> int:
        return min((segment.start for segment in self._segments), default=0)

    @property
    def segments(self) -> List[Segment]:
        return list(self._segments)

    def read(self, addr: int, length: int) -> bytes:
        self.reads.append((addr, length))
        for segment in self._segments:
            if segment.start <= addr < segment.end:
                data = self._data[segment.start][:segment.data_length]
                return data[addr - segment.start:addr - segment.start + length]
        return b""

    # changes and undo
    def _state(self) -> Any:
        return copy.deepcopy((self._user_symbols, self._functions, self._comments, self._tags, self._metadata,
                              self._tag_types))

    def _check(self, operation: str) -> None:
        if self.fail_on == operation:
            raise RuntimeError(f"injected failure in {operation}")

    def begin_undo_actions(self, anonymous_allowed: bool = True) -> str:
        assert self._undo_open is None, "undo groups must not nest"
        self._undo_open = f"undo-{len(self.undo_groups) + self.reverted}"
        self._snapshot = self._state()
        return self._undo_open

    def commit_undo_actions(self, id: Optional[str] = None) -> None:
        assert id == self._undo_open
        self.undo_groups.append(id)
        self._undo_open = None

    def revert_undo_actions(self, id: Optional[str] = None) -> None:
        assert id == self._undo_open
        (self._user_symbols, self._functions, self._comments, self._tags, self._metadata,
         self._tag_types) = self._snapshot
        self._undo_open = None
        self.reverted += 1

    # functions and symbols
    @property
    def functions(self) -> List[Function]:
        return [self._functions[address] for address in sorted(self._functions)]

    def add_function(self, addr: int, plat: Any = None, auto_discovered: bool = False,
                     func_type: Any = None) -> Optional[Function]:
        self._check("add_function")
        if not any(segment.start <= addr < segment.end and segment.executable for segment in self._segments):
            return None
        function = self._functions.setdefault(addr, Function(self, addr))
        return function

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return self._functions.get(addr)

    def define_auto_symbol(self, sym: CoreSymbol) -> None:
        self._auto_symbols[sym.address] = CoreSymbol(sym.type, sym.address, sym.name, auto=True)

    def define_user_symbol(self, sym: CoreSymbol) -> None:
        self._check("define_user_symbol")
        self._user_symbols[sym.address] = CoreSymbol(sym.type, sym.address, sym.name, auto=False)

    def undefine_user_symbol(self, sym: CoreSymbol) -> None:
        self._user_symbols.pop(sym.address, None)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[CoreSymbol]:
        return self._user_symbols.get(addr) or self._auto_symbols.get(addr)

    # comments
    def get_comment_at(self, addr: int) -> str:
        return self._comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        if comment:
            self._comments[addr] = comment
        else:
            self._comments.pop(addr, None)

    # tags
    def create_tag_type(self, name: str, icon: str) -> TagType:
        tag_type = TagType(name, icon)
        self._tag_types[name] = tag_type
        return tag_type

    def get_tag_type(self, name: str) -> Optional[TagType]:
        return self._tag_types.get(name)

    @property
    def tag_types(self) -> Dict[str, TagType]:
        return dict(self._tag_types)

    def add_tag(self, addr: int, tag_type_name: str, data: str, user: bool = True) -> None:
        tag_type = self.get_tag_type(tag_type_name)
        if tag_type is None:
            return
        self._tags.setdefault(addr, []).append(Tag(tag_type, data))

    def get_tags_at(self, addr: int, auto: Optional[bool] = None) -> List[Tag]:
        return list(self._tags.get(addr, []))

    def remove_user_data_tag(self, addr: int, tag: Tag) -> None:
        remaining = [item for item in self._tags.get(addr, []) if item is not tag]
        if remaining:
            self._tags[addr] = remaining
        else:
            self._tags.pop(addr, None)

    def remove_user_data_tags_of_type(self, addr: int, tag_type: str) -> None:
        remaining = [tag for tag in self._tags.get(addr, []) if tag.type.name != tag_type]
        if remaining:
            self._tags[addr] = remaining
        else:
            self._tags.pop(addr, None)

    # metadata
    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        self._check("store_metadata")
        self._metadata[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self._metadata:
            raise KeyError(key)
        return self._metadata[key]

    def remove_metadata(self, key: str) -> None:
        if key not in self._metadata:
            raise KeyError(key)
        del self._metadata[key]


def _reset() -> None:
    """Clear every piece of recorded state."""
    LOG.clear()
    Settings._reset()
    PluginCommand._reset()
    BackgroundTaskThread._reset()
    RESPONSES.clear()
    PROMPTS.clear()
    MESSAGES.clear()
    REPORTS.clear()
