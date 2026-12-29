"""End-to-end analysis: find the RTR header, decode the method map and produce method names."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from . import names, rtr
from . import budget
from .budget import NameBudget, WorkLimitError, WorkMeter
from .classify import DEFAULT_FRAMEWORK_PREFIXES, is_framework
from .errors import ParseError
from .image import Image
from .invokemap import count_hashtable_entries, parse_invoke_map, parse_type_map
from .metadata import Handle, HandleType, MetadataReader, METHOD_STATIC
from .methodmap import parse_method_map
from .names import NameFormatter, clip, generic_suffix, list_limit

STATUS_OK = "ok"
STATUS_NO_HEADER = "no_header"
STATUS_UNSUPPORTED = "unsupported_version"
STATUS_NO_MAP = "no_method_map"
STATUS_ERROR = "error"

SOURCE_STACK_TRACE = "stacktrace"
SOURCE_INVOKE_MAP = "invokemap"

#: Most types and methods visited while indexing methods by their declaring type (InvokeMap fallback).
MAX_INDEXED_RECORDS = 4_000_000
#: Map entries named between two explicit progress updates (the work meter also polls by work done).
PROGRESS_ENTRIES = 4096
#: InvokeMap entry flag ``InvokeTableFlags.IsGenericMethod`` (ILCompiler): the entry is a generic method.
INVOKE_IS_GENERIC_METHOD = 0x02


@dataclass(frozen=True)
class AnalysisOptions:
    framework_prefixes: tuple[str, ...] = DEFAULT_FRAMEWORK_PREFIXES
    use_invoke_map: bool = True
    scan_executable: bool = True
    clear_thumb_bit: bool = False


@dataclass(slots=True)
class MethodName:
    """A named method entry point."""

    address: int
    symbol: str
    signature: str
    namespace: str
    assembly: str
    framework: bool
    source: str
    hidden: bool = False
    note: str = ""
    aliases: list[str] = field(default_factory=list)


@dataclass
class AnalysisResult:
    status: str
    message: str = ""
    header: rtr.RtrHeader | None = None
    headers_found: int = 0
    image_base: int = 0
    methods: list[MethodName] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    entries: int = 0
    #: ``True`` when the map held more entries than :data:`~.budget.MAX_MAP_ENTRIES`; ``entries`` is then a
    #: lower bound of what the image holds.
    entries_truncated: bool = False
    hidden_unnamed: int = 0
    undecodable: int = 0
    outside_code: int = 0
    folded: int = 0
    truncated_names: int = 0
    invoke_without_metadata: int = 0
    invoke_without_entrypoint: int = 0
    ambiguous: int = 0
    #: Invoke map entries whose type map (301) owner does not list the method; named after the only type
    #: that does and marked as uncertain.
    owner_conflicts: int = 0
    #: Names of folded methods past :data:`~.budget.MAX_ALIASES` per address: counted in ``folded`` only.
    aliases_dropped: int = 0
    virtual_invoke_entries: int | None = None
    source: str = ""

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK


Check = Callable[[str], None]


def _noop(_message: str) -> None:
    return None


def _section_bytes(image: Image, header: rtr.RtrHeader, section_id: int) -> tuple[memoryview, int] | None:
    row = header.row(section_id)
    if row is None or row.end is None:
        return None
    return image.view(row.start, row.end - row.start), row.start


def find_header(image: Image, options: AnalysisOptions, result: AnalysisResult, check: Check) -> rtr.RtrHeader | None:
    scan = rtr.scan(image, include_executable=False, check=check)
    if not scan.headers and options.scan_executable:
        scan = rtr.scan(image, include_executable=True, check=check)
    if scan.truncated:
        result.warnings.append(f"the header scan stopped after {scan.signature_hits} aligned signature hits and "
                               f"{scan.matches} signature matches in all; at least that many candidates exist "
                               "and a header past them was not examined")
    result.headers_found = len(scan.headers)
    if not scan.headers:
        return None
    if len(scan.headers) > 1:
        result.warnings.append(f"{len(scan.headers)} valid RTR headers found; using the one at "
                               f"{scan.headers[0].address:#x}")
    return scan.headers[0]


def analyze(image: Image, options: AnalysisOptions = AnalysisOptions(), check: Check | None = None) -> AnalysisResult:
    """Analyze ``image``. Never raises :class:`ParseError`: malformed data yields ``status == "error"``."""
    check = check or _noop
    result = AnalysisResult(STATUS_NO_HEADER, image_base=image.image_base)
    try:
        header = find_header(image, options, result, check)
        if header is None:
            result.message = "No NativeAOT ReadyToRun header was found; this does not look like a NativeAOT image."
            return result
        result.header = header
        layout = header.layout
        if layout is None:
            result.status = STATUS_UNSUPPORTED
            result.message = (f"RTR header version {header.version} is not supported (supported major versions: "
                              + ", ".join(f"{item.major} ({item.runtime})" for item in rtr.LAYOUTS)
                              + "); nothing was annotated.")
            return result
        metadata_section = _section_bytes(image, header, rtr.SECTION_EMBEDDED_METADATA)
        if metadata_section is None:
            result.status = STATUS_NO_MAP
            result.message = "The image has no embedded metadata section (313), so methods cannot be named."
            return result
        stack_trace = _section_bytes(image, header, rtr.SECTION_STACK_TRACE_METHOD_MAP)
        invoke = _section_bytes(image, header, rtr.SECTION_INVOKE_MAP)
        fixups = _section_bytes(image, header, rtr.SECTION_COMMON_FIXUPS)
        type_map = _section_bytes(image, header, rtr.SECTION_TYPE_MAP)
        input_size = sum(len(section[0]) for section in (metadata_section, stack_trace, invoke, fixups, type_map)
                         if section is not None)
        meter = WorkMeter.for_input(input_size, check)
        metadata = MetadataReader(metadata_section[0], layout, meter)
        formatter = NameFormatter(metadata)
        virtual = _section_bytes(image, header, rtr.SECTION_VIRTUAL_INVOKE_MAP)
        if virtual is not None:
            try:
                result.virtual_invoke_entries = count_hashtable_entries(virtual[0], check, result.warnings)
            except ParseError as exc:  # only a statistic: report it and go on
                result.warnings.append(f"the virtual invoke map (307) could not be read: {exc}")
        if stack_trace is not None:
            _name_from_stack_trace(image, stack_trace, metadata, formatter, options, result, check)
        if not result.entries:
            # No stack trace data (StackTraceSupport=false leaves the section absent or empty).
            if not options.use_invoke_map:
                result.status = STATUS_NO_MAP
                result.message = ("The image has no stack trace method map entries (section 327) and the "
                                  "InvokeMap fallback is turned off.")
                return result
            if invoke is None or fixups is None:
                result.status = STATUS_NO_MAP
                result.message = ("The image has neither stack trace method map entries (section 327) nor an "
                                  "invoke map (sections 306 and 308).")
                return result
            _name_from_invoke_map(image, invoke, fixups, type_map, metadata, formatter, layout, options, result, check)
    except ParseError as exc:
        result.status = STATUS_ERROR
        result.message = f"Malformed NativeAOT data: {exc}. Nothing was annotated."
        result.methods = []
        return result
    if result.truncated_names:
        result.warnings.append(f"{result.truncated_names} names were longer than {names.MAX_NAME_CHARS} characters or "
                               "held a parameter or generic argument list too long to show whole, and were "
                               "shortened (they end in '...')")
    if result.aliases_dropped:
        result.warnings.append(f"{result.aliases_dropped} names of methods folded onto an address that already lists "
                               f"{budget.MAX_ALIASES} other names were counted as folded but not listed")
    result.methods.sort(key=lambda method: method.address)
    result.status = STATUS_OK
    result.message = f"{len(result.methods)} method entry points named from the {result.source} data."
    return result


def _code_address(image: Image, address: int, options: AnalysisOptions) -> int | None:
    if options.clear_thumb_bit:
        address &= ~1
    return address if image.is_executable(address) else None


def _progress(meter: WorkMeter, check: Check, index: int, total: int) -> None:
    """Report naming progress every :data:`PROGRESS_ENTRIES` entries and start the entry's work allowance."""
    if index % PROGRESS_ENTRIES == 0:
        meter.status = f"naming methods ({index} of {total})"
        check(meter.status)
    meter.begin_entry()


def _stop_naming(result: AnalysisResult, exc: WorkLimitError, index: int) -> None:
    """The whole analysis ran out of work: keep what is named, count and report the rest."""
    left = result.entries - index
    result.undecodable += left
    result.warnings.append(f"naming stopped at entry {index} of {result.entries}: {exc}; the remaining {left} "
                           "entries were not named and are counted as not decoded")


def _add(result: AnalysisResult, by_address: dict[int, MethodName], method: MethodName) -> None:
    existing = by_address.get(method.address)
    if existing is None:
        by_address[method.address] = method
        result.methods.append(method)
    elif method.symbol != existing.symbol and method.symbol not in existing.aliases:
        result.folded += 1
        if len(existing.aliases) < budget.MAX_ALIASES:
            existing.aliases.append(method.symbol)
        else:
            result.aliases_dropped += 1


class _NameMaker:
    """The one place an entry's symbol and signature are built, shortened, counted and bounded.

    A name counts as shortened when :func:`clip` cut it or when a parameter or generic argument list in
    it was cut (see :func:`~.names.bounded_list`), and every name kept is charged to a
    :class:`~.budget.NameBudget`, so the strings one analysis keeps (and the symbols and comments an apply
    writes) stay bounded whatever the metadata repeats. Past the budget it raises
    :class:`~.budget.NameLimitError`, which stops naming like the work allowance does.
    """

    __slots__ = ("result", "formatter", "budget", "_cuts")

    def __init__(self, result: AnalysisResult, formatter: NameFormatter) -> None:
        self.result = result
        self.formatter = formatter
        self.budget = NameBudget()
        self._cuts = 0

    def begin(self) -> None:
        """Call before formatting the parts of one entry's name."""
        self._cuts = self.formatter.lists_cut

    def make(self, type_symbol: str, type_display: str, method_name: str, arguments: list[str],
             parameters: str) -> tuple[str, str]:
        symbol, clipped = clip(f"{type_symbol}::{method_name}{generic_suffix(arguments, '<', '>')}")
        signature, clipped_signature = clip(
            f"{type_display}.{method_name}{generic_suffix(arguments, '[', ']')}{parameters}")
        self.budget.take(len(symbol) + len(signature))
        self.result.truncated_names += int(clipped or clipped_signature or self.formatter.lists_cut != self._cuts)
        return symbol, signature


def _name_from_stack_trace(image: Image, section: tuple[memoryview, int], metadata: MetadataReader,
                           formatter: NameFormatter, options: AnalysisOptions, result: AnalysisResult,
                           check: Check) -> None:
    result.source = SOURCE_STACK_TRACE
    method_map = parse_method_map(section[0], section[1], metadata, check)
    result.entries = len(method_map.entries)
    if method_map.truncated:
        result.entries_truncated = True
        result.warnings.append(f"the stack trace method map (327) declares {method_map.declared_count} entries; "
                               f"only the first {result.entries} were read (entry limit), the other "
                               f"{method_map.declared_count - result.entries} were not named")
    by_address: dict[int, MethodName] = {}
    meter = metadata.meter
    maker = _NameMaker(result, formatter)
    for index, entry in enumerate(method_map.entries):
        _progress(meter, check, index, result.entries)
        address = _code_address(image, entry.address, options)
        if address is None:
            result.outside_code += 1
            continue
        if entry.owning_type.is_nil:
            if entry.hidden:  # the runtime drops the metadata of methods hidden from stack traces
                result.hidden_unnamed += 1
            else:  # malformed: only hidden entries come without an owning type
                result.undecodable += 1
                if result.undecodable <= 5:
                    result.warnings.append(f"entry at {entry.address:#x} has no owning type although it is not "
                                           "hidden from stack traces, so it could not be named")
            continue
        try:
            maker.begin()
            method_arguments: tuple[Handle, ...] = ()
            declared_arguments = 0
            if entry.generic_arguments:
                # Only the arguments that can fit in a name are read; a method generic parameter past them
                # keeps its placeholder in a name that is already counted as truncated.
                method_arguments, declared_arguments = metadata.string_array_prefix(entry.generic_arguments,
                                                                                    list_limit())
            argument_handles = tuple(Handle(HandleType.ConstantStringValue, h.offset) for h in method_arguments)
            context = formatter.type_context(entry.owning_type, argument_handles)
            type_display = formatter.type_name(entry.owning_type, qualify=True, context=context)
            type_symbol = formatter.type_name(entry.owning_type, qualify=True, reflection=True, context=context)
            method_name = formatter.text(entry.name)
            arguments = formatter.argument_names(argument_handles, context, declared_arguments > len(argument_handles))
            parameters = formatter.parameters(entry.signature, context) if entry.signature else "()"
            namespace, assembly = formatter.namespace_and_assembly(entry.owning_type)
            symbol, signature = maker.make(type_symbol, type_display, method_name, arguments, parameters)
        except WorkLimitError as exc:
            _stop_naming(result, exc, index)
            break
        except ParseError as exc:
            result.undecodable += 1
            if result.undecodable <= 5:
                result.warnings.append(f"entry at {entry.address:#x} could not be named: {exc}")
            continue
        _add(result, by_address, MethodName(
            address, symbol, signature, namespace, assembly,
            is_framework(namespace, assembly, options.framework_prefixes), SOURCE_STACK_TRACE, entry.hidden))
    meter.end_entry()


class _SkippedRecords:
    """Collects metadata records that could not be read so one bad record is skipped, not fatal.

    A :class:`WorkLimitError` (the whole analysis allowance is used up) still propagates.
    """

    __slots__ = ("count", "first")

    def __init__(self) -> None:
        self.count = 0
        self.first = ""

    def read(self, kind: str, offset: int, reader: Callable[[int], object]):
        """``reader(offset)``, or ``None`` (counted) when the record is malformed."""
        try:
            return reader(offset)
        except WorkLimitError:
            raise
        except ParseError as exc:
            self.count += 1
            if not self.first:
                self.first = f"{kind} at metadata offset {offset:#x}: {exc}"
            return None

    def report(self, warnings: list[str] | None) -> None:
        if self.count and warnings is not None:
            warnings.append(f"at least {self.count} metadata records could not be read while indexing methods by "
                            f"their declaring type and were skipped (first: {self.first}); methods only they "
                            "declare count as ambiguous and are not named")


def _declaring_types(metadata: MetadataReader, check: Check, warnings: list[str] | None = None,
                     skipped: "_SkippedRecords | None" = None) -> dict[int, list[int]]:
    """Map every method record offset to the type definitions that list it (shared records list several).

    A malformed scope, namespace or type record is skipped, counted in ``skipped`` and reported in a
    warning added to ``warnings``; the index is then incomplete.
    """
    declaring: dict[int, list[int]] = {}
    seen_namespaces: set[int] = set()
    seen_types: set[int] = set()
    namespaces: list[int] = []
    skipped = skipped if skipped is not None else _SkippedRecords()
    scopes = skipped.read("scope definition list", 0, lambda _offset: metadata.scope_definitions()) or ()
    for scope in scopes:
        definition = skipped.read("scope definition", scope, metadata.scope_definition)
        if definition is not None and definition.root_namespace:
            namespaces.append(definition.root_namespace)
    types: list[int] = []
    visited = 0
    while namespaces:
        offset = namespaces.pop()
        if offset in seen_namespaces:
            continue
        seen_namespaces.add(offset)
        namespace = skipped.read("namespace definition", offset, metadata.namespace_definition)
        if namespace is None:
            continue
        namespaces.extend(namespace.namespace_definitions)
        types.extend(namespace.type_definitions)
        visited += 1
        if visited > MAX_INDEXED_RECORDS:
            raise ParseError("metadata has more namespaces and types than the indexing limit")
    while types:
        offset = types.pop()
        if offset in seen_types:
            continue
        seen_types.add(offset)
        definition = skipped.read("type definition", offset, metadata.type_definition)
        if definition is None:
            continue
        types.extend(definition.nested_types)
        for method in definition.methods:
            owners = declaring.setdefault(method, [])
            # Each type is visited once and lists its methods together, so a repeat can only be the last owner.
            if not owners or owners[-1] != offset:
                owners.append(offset)
        visited += 1
        if visited % 8192 == 0:
            check("indexing metadata types")
        if visited > MAX_INDEXED_RECORDS:
            raise ParseError("metadata has more namespaces and types than the indexing limit")
    skipped.report(warnings)
    return declaring


def _name_from_invoke_map(image: Image, invoke: tuple[memoryview, int], fixups: tuple[memoryview, int],
                          type_map: tuple[memoryview, int] | None, metadata: MetadataReader,
                          formatter: NameFormatter, layout: rtr.Layout, options: AnalysisOptions,
                          result: AnalysisResult, check: Check) -> None:
    result.source = SOURCE_INVOKE_MAP
    result.warnings.append("The stack trace method map (327) is absent or empty; names come from the reflection "
                           "InvokeMap and cover only reflection-invokable methods.")
    invoke_map = parse_invoke_map(invoke[0], fixups[0], fixups[1], layout, check)
    result.entries = len(invoke_map.entries)
    if invoke_map.truncated:
        result.entries_truncated = True
        result.warnings.append(f"the invoke map (306) holds at least {result.entries + 1} entries; only the first "
                               f"{result.entries} were read (entry limit), the rest were not named")
    result.invoke_without_metadata = invoke_map.without_metadata
    result.invoke_without_entrypoint = invoke_map.without_entrypoint
    skipped = _SkippedRecords()
    declaring = _declaring_types(metadata, check, result.warnings, skipped)
    owner_tokens = parse_type_map(type_map[0], fixups[0], fixups[1], check, result.warnings) if type_map is not None else {}
    by_address: dict[int, MethodName] = {}
    meter = metadata.meter
    maker = _NameMaker(result, formatter)
    for index, entry in enumerate(invoke_map.entries):
        _progress(meter, check, index, result.entries)
        if entry.method is None or entry.address is None:
            continue
        address = _code_address(image, entry.address, options)
        if address is None:
            result.outside_code += 1
            continue
        candidates = declaring.get(entry.method, [])
        owner = None
        mapped_owner = None
        token = owner_tokens.get(entry.owner)
        if token is not None:
            handle = metadata.handle_from_token(token)
            if handle.kind == HandleType.TypeDefinition:
                mapped_owner = handle.offset
                if handle.offset in candidates:
                    owner = handle.offset
        # The sole indexed owner is used when the type map does not decide, but it is presented as uncertain
        # when the type map names another type (a conflict), or when skipped records left the index
        # incomplete (the method may be shared with a type that could not be read).
        uncertain = ""
        if owner is None and len(candidates) == 1:
            owner = candidates[0]
            if mapped_owner is not None:
                result.owner_conflicts += 1
                uncertain = "the type map (301) names a type that does not declare it"
            elif skipped.count > 0:
                uncertain = "some metadata records could not be read"
        if owner is None:
            result.ambiguous += 1
            continue
        try:
            maker.begin()
            owning_type = Handle(HandleType.TypeDefinition, owner)
            method = metadata.method(entry.method)
            method_generics = tuple(Handle(HandleType.GenericParameter, offset)
                                    for offset in method.generic_parameters)
            context = formatter.type_context(owning_type, method_generics)
            type_display = formatter.type_name(owning_type, qualify=True, context=context)
            type_symbol = formatter.type_name(owning_type, qualify=True, reflection=True, context=context)
            method_name = formatter.text(method.name)
            arguments = formatter.argument_names(method_generics, context)
            parameters = formatter.parameters(method.signature, context) if method.signature else "()"
            namespace, assembly = formatter.namespace_and_assembly(owning_type)
            unboxing = not method.flags & METHOD_STATIC and formatter.is_value_type(owner)
            symbol, signature = maker.make(type_symbol, type_display, method_name, arguments, parameters)
        except WorkLimitError as exc:
            _stop_naming(result, exc, index)
            break
        except ParseError as exc:
            result.undecodable += 1
            if result.undecodable <= 5:
                result.warnings.append(f"invoke map method {entry.method:#x} could not be named: {exc}")
            continue
        note = "partial: from the reflection InvokeMap"
        if unboxing:
            note += "; the entry point may be an unboxing stub"
        if entry.flags & INVOKE_IS_GENERIC_METHOD:
            note += "; generic method"
        if uncertain:
            note += f"; declaring type uncertain ({uncertain})"
        _add(result, by_address, MethodName(
            address, symbol, signature, namespace, assembly,
            is_framework(namespace, assembly, options.framework_prefixes), SOURCE_INVOKE_MAP, False, note))
    meter.end_entry()
    if result.owner_conflicts:
        result.warnings.append(f"{result.owner_conflicts} invoke map entries have a type map (301) owner that does not "
                               "declare their method; they were named after the only type that does and the name "
                               "is marked as uncertain")
