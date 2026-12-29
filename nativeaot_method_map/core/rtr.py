"""The NativeAOT ``ReadyToRunHeader``: signature scan, shape validation and per-version layouts.

Header layout (dotnet/runtime ``ModuleHeaders.h`` / ``ReadyToRunHeaderNode.cs``)::

    uint32 Signature = 0x00525452 ('RTR')   uint16 MajorVersion   uint16 MinorVersion
    uint32 Flags   uint16 NumberOfSections   uint8 EntrySize (8 + 2 * pointer size)   uint8 EntryType (1)
    ModuleInfoRow[NumberOfSections]: int32 SectionId, int32 Flags (1 = HasEndPointer), ptr Start, ptr End

Rows are sorted by section id. Which metadata encoding the image uses depends on the major version;
:func:`layout_for` returns ``None`` for versions this plugin does not know, and callers then stop
without annotating anything (fail closed).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from .errors import ParseError
from .image import Image

SIGNATURE = b"RTR\x00"
HEADER_SIZE = 16
ENTRY_TYPE_POINTER = 1
HAS_END_POINTER = 1
MAX_SECTIONS = 1024
#: Lowest and highest plausible section ids (NativeAOT uses 200-299 and the 300-399 blob range).
MIN_SECTION_ID = 100
MAX_SECTION_ID = 999
#: Most signature hits examined before the scan stops (a warning says the result is a lower bound).
MAX_CANDIDATES = 4096
#: Most signature matches (aligned or not) examined before the scan stops; unaligned matches cost
#: work too, so they are bounded separately (a warning says the result is a lower bound).
MAX_MATCHES = 1 << 16
#: ``check`` is polled every this many signature matches (and once per scan window).
POLL_MATCHES = 64
#: Scan window; windows overlap by ``len(SIGNATURE) - 1`` bytes so no match is missed.
SCAN_WINDOW = 1 << 20

#: Section ids of the ``ReflectionMapBlob`` range used here (300 + blob id).
SECTION_TYPE_MAP = 301
SECTION_INVOKE_MAP = 306
SECTION_VIRTUAL_INVOKE_MAP = 307
SECTION_COMMON_FIXUPS = 308
SECTION_EMBEDDED_METADATA = 313
SECTION_STACK_TRACE_METHOD_MAP = 327

SECTION_NAMES = (
    (200, "StringTable"), (201, "GCStaticRegion"), (202, "ThreadStaticRegion"), (204, "TypeManagerIndirection"),
    (205, "EagerCctor"), (206, "FrozenObjectRegion"), (207, "DehydratedData"), (208, "ThreadStaticOffsetRegion"),
    (212, "ImportAddressTables"), (213, "ModuleInitializerList"),
    (301, "TypeMap"), (302, "ArrayMap"), (303, "PointerTypeMap"), (304, "FunctionPointerTypeMap"),
    (306, "InvokeMap"), (307, "VirtualInvokeMap"), (308, "CommonFixupsTable"), (309, "FieldAccessMap"),
    (310, "CCtorContextMap"), (311, "ByRefTypeMap"), (313, "EmbeddedMetadata"),
    (315, "UnboxingAndInstantiatingStubMap"), (316, "StructMarshallingStubMap"), (317, "DelegateMarshallingStubMap"),
    (318, "GenericVirtualMethodTable"), (319, "InterfaceGenericVirtualMethodTable"), (321, "TypeTemplateMap"),
    (322, "GenericMethodsTemplateMap"), (324, "BlobIdResourceIndex"), (325, "BlobIdResourceData"),
    (326, "BlobIdStackTraceEmbeddedMetadata"), (327, "BlobIdStackTraceMethodRvaToTokenMapping"),
    (330, "NativeLayoutInfo"), (331, "NativeReferences"), (332, "GenericsHashtable"), (333, "NativeStatics"),
    (334, "StaticsInfoHashtable"), (335, "GenericMethodsHashtable"), (336, "ExactMethodInstantiationsHashtable"),
    (340, "ExternalTypeMap"), (341, "ProxyTypeMap"),
)


def section_name(section_id: int) -> str:
    for known, name in SECTION_NAMES:
        if known == section_id:
            return name
    return f"Section{section_id}"


@dataclass(frozen=True)
class Layout:
    """How one RTR major version encodes NativeFormat metadata handles.

    ``token_shift``: bit position of the handle type in a 32-bit token (the stack trace map's owning
    type). ``handle_type_bits``: low bits holding the handle type in a compressed generic handle.
    ``invoke_metadata_flag``: InvokeMap entries carry the metadata handle only when flag 0x4 is set.
    """

    major: int
    runtime: str
    token_shift: int
    handle_type_bits: int
    invoke_metadata_flag: bool

    @property
    def offset_mask(self) -> int:
        return (1 << self.token_shift) - 1


#: Known layouts: .NET 8 (RTR 9), .NET 9 (RTR 10) and .NET 10 (RTR 16).
LAYOUTS = (
    Layout(9, ".NET 8", 24, 8, True),
    Layout(10, ".NET 9", 24, 8, True),
    Layout(16, ".NET 10", 25, 7, False),
)


def layout_for(major: int) -> Layout | None:
    """The layout of an RTR major version, or ``None`` when it is not supported."""
    for layout in LAYOUTS:
        if layout.major == major:
            return layout
    return None


@dataclass(frozen=True)
class SectionRow:
    section_id: int
    flags: int
    start: int
    end: int | None

    @property
    def size(self) -> int | None:
        return None if self.end is None else self.end - self.start

    @property
    def name(self) -> str:
        return section_name(self.section_id)


@dataclass(frozen=True)
class RtrHeader:
    address: int
    major: int
    minor: int
    flags: int
    rows: tuple[SectionRow, ...]

    @property
    def layout(self) -> Layout | None:
        return layout_for(self.major)

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}"

    def row(self, section_id: int) -> SectionRow | None:
        for row in self.rows:
            if row.section_id == section_id:
                return row
        return None


def parse_header(image: Image, address: int) -> RtrHeader:
    """Parse and validate the header at ``address``; raise :class:`ParseError` when the shape is wrong."""
    if image.read(address, 4) != SIGNATURE:
        raise ParseError(f"no RTR signature at {address:#x}")
    major = image.u16(address + 4)
    minor = image.u16(address + 6)
    flags = image.u32(address + 8)
    count = image.u16(address + 12)
    entry_size = image.u8(address + 14)
    entry_type = image.u8(address + 15)
    pointer = image.pointer_size
    if entry_size != 8 + 2 * pointer:
        raise ParseError(f"entry size {entry_size} does not match pointer size {pointer}")
    if entry_type != ENTRY_TYPE_POINTER:
        raise ParseError(f"unexpected entry type {entry_type}")
    if not 0 < count <= MAX_SECTIONS:
        raise ParseError(f"implausible section count {count}")
    if not image.contains(address, HEADER_SIZE + count * entry_size):
        raise ParseError("section table runs past the mapped image")
    rows = []
    previous = -1
    for index in range(count):
        row_address = address + HEADER_SIZE + index * entry_size
        section_id = image.i32(row_address)
        row_flags = image.i32(row_address + 4)
        start = image.pointer(row_address + 8)
        end_value = image.pointer(row_address + 8 + pointer)
        if not MIN_SECTION_ID <= section_id <= MAX_SECTION_ID or section_id <= previous:
            raise ParseError(f"section id {section_id} out of range or order")
        if row_flags & ~HAS_END_POINTER:
            raise ParseError(f"section {section_id} has unknown flags {row_flags:#x}")
        segment = image.segment_at(start)
        if segment is None and row_flags & HAS_END_POINTER and end_value == start and start > 0:
            # An empty section may sit exactly at the end of the segment that holds the sections before it.
            before = image.segment_at(start - 1)
            segment = before if before is not None and before.end == start else None
        if segment is None:
            raise ParseError(f"section {section_id} starts outside the mapped image ({start:#x})")
        end: int | None = None
        if row_flags & HAS_END_POINTER:
            if not start <= end_value <= segment.end:
                raise ParseError(f"section {section_id} has an invalid end pointer")
            end = end_value
        elif end_value != 0:
            raise ParseError(f"section {section_id} has an end pointer without the flag")
        rows.append(SectionRow(section_id, row_flags, start, end))
        previous = section_id
    return RtrHeader(address, major, minor, flags, tuple(rows))


@dataclass(frozen=True)
class ScanResult:
    headers: tuple[RtrHeader, ...]
    signature_hits: int
    truncated: bool
    #: Every signature match seen, pointer-aligned or not (``signature_hits`` counts only aligned ones).
    matches: int = 0


class _ScanBudget:
    """Counts every signature match, aligned or not, and polls ``check`` so no scan phase runs unbounded.

    ``check`` is called once per scan window and every :data:`POLL_MATCHES` matches; the scan stops
    after :data:`MAX_MATCHES` matches or :data:`MAX_CANDIDATES` aligned candidates.
    """

    __slots__ = ("check", "matches", "hits", "truncated")

    def __init__(self, check: Callable[[str], None] | None) -> None:
        self.check = check
        self.matches = 0
        self.hits = 0
        self.truncated = False

    def poll(self) -> None:
        if self.check is not None:
            self.check("scanning for the RTR header")

    def match(self) -> bool:
        """Count one raw match; ``False`` means the scan must stop (the result is a lower bound)."""
        if self.matches >= MAX_MATCHES:
            self.truncated = True
            return False
        self.matches += 1
        if self.matches % POLL_MATCHES == 0:
            self.poll()
        return True

    def candidate(self) -> bool:
        """Count one aligned candidate; ``False`` means the candidate cap is reached."""
        if self.hits >= MAX_CANDIDATES:
            self.truncated = True
            return False
        self.hits += 1
        return True


def _scan_segment(image: Image, segment, budget: _ScanBudget, headers: list[RtrHeader]) -> bool:
    """Scan one segment; ``False`` when a cap stopped the scan."""
    overlap = len(SIGNATURE) - 1
    alignment = image.pointer_size
    data = segment.data
    size = len(data)
    window_start = 0
    while window_start < size:
        budget.poll()
        window_end = min(size, window_start + SCAN_WINDOW + overlap)
        chunk = data[window_start:window_end]
        position = chunk.find(SIGNATURE)
        while position != -1:
            offset = window_start + position
            if offset < window_start + SCAN_WINDOW:  # matches in the overlap belong to the next window
                if not budget.match():
                    return False
                if (segment.start + offset) % alignment == 0:
                    if not budget.candidate():
                        return False
                    try:
                        headers.append(parse_header(image, segment.start + offset))
                    except ParseError:
                        pass
            position = chunk.find(SIGNATURE, position + 1)
        window_start += SCAN_WINDOW
    return True


def scan(image: Image, include_executable: bool = False,
         check: Callable[[str], None] | None = None) -> ScanResult:
    """Find every pointer-aligned 'RTR' signature whose header and section table validate.

    Non-executable segments are scanned first (the header lives in a data section); executable
    segments are scanned only with ``include_executable``. Work is bounded by :data:`MAX_MATCHES`
    signature matches (aligned or not) and :data:`MAX_CANDIDATES` aligned candidates, and ``check``
    is polled once per window and every :data:`POLL_MATCHES` matches, so the scan can be cancelled.
    """
    headers: list[RtrHeader] = []
    budget = _ScanBudget(check)
    passes = (False, True) if include_executable else (False,)
    for executable in passes:
        for segment in image.segments:
            if segment.executable != executable:
                continue
            if not _scan_segment(image, segment, budget, headers):
                return ScanResult(tuple(headers), budget.hits, True, budget.matches)
    return ScanResult(tuple(headers), budget.hits, budget.truncated, budget.matches)
