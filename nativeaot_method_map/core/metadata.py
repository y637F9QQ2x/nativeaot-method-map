"""NativeFormat metadata (the ``EmbeddedMetadata`` blob): handle decoding and record readers.

Record field orders follow the generated reader in dotnet/runtime (``NativeFormatReaderGen.cs`` and
``MdBinaryReaderGen.cs``); they are the same for .NET 8, 9 and 10. What differs is the handle
encoding, described by :class:`~.rtr.Layout`. Only the records needed to name methods are decoded.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from typing import NamedTuple

from .budget import BoundedCache, WorkMeter
from .errors import ParseError
from .nativeformat import NativeReader
from .rtr import Layout

SIGNATURE = 0xDEADDFFD
#: Most handles a single collection may hold.
MAX_COLLECTION = 1 << 20


class HandleType(enum.IntEnum):
    """NativeFormat metadata handle types (identical values in .NET 8, 9 and 10 for these members)."""

    Null = 0x0
    ArraySignature = 0x1
    ByReferenceSignature = 0x2
    ConstantStringArray = 0x19
    ConstantStringValue = 0x1A
    FunctionPointerSignature = 0x25
    GenericParameter = 0x26
    Method = 0x28
    MethodInstantiation = 0x29
    MethodSignature = 0x2B
    MethodTypeVariableSignature = 0x2C
    ModifiedType = 0x2D
    NamespaceDefinition = 0x2F
    NamespaceReference = 0x30
    PointerSignature = 0x32
    QualifiedMethod = 0x36
    SZArraySignature = 0x37
    ScopeDefinition = 0x38
    ScopeReference = 0x39
    TypeDefinition = 0x3A
    TypeForwarder = 0x3B
    TypeInstantiationSignature = 0x3C
    TypeReference = 0x3D
    TypeSpecification = 0x3E
    TypeVariableSignature = 0x3F


class Handle(NamedTuple):
    """A typed reference to a record: its handle type and its offset in the metadata blob."""

    kind: int
    offset: int

    @property
    def is_nil(self) -> bool:
        return self.offset == 0


NIL = Handle(HandleType.Null, 0)


@dataclass(frozen=True)
class TypeDefinition:
    flags: int
    base_type: Handle
    namespace: int
    name: int
    enclosing_type: int
    nested_types: tuple[int, ...]
    methods: tuple[int, ...]
    generic_parameters: tuple[int, ...]


@dataclass(frozen=True)
class TypeHeader:
    """The fixed fields of a type definition: everything a name needs, without the member collections."""

    flags: int
    base_type: Handle
    namespace: int
    name: int
    enclosing_type: int


@dataclass(frozen=True)
class TypeReference:
    parent: Handle
    name: int


@dataclass(frozen=True)
class NamespaceDefinition:
    parent: Handle
    name: int
    type_definitions: tuple[int, ...]
    namespace_definitions: tuple[int, ...]


@dataclass(frozen=True)
class NamespaceReference:
    parent: Handle
    name: int


@dataclass(frozen=True)
class NamespaceHeader:
    """The parent and name of a namespace definition, without its type and namespace lists."""

    parent: Handle
    name: int


@dataclass(frozen=True)
class Scope:
    name: int
    version: tuple[int, int, int, int]
    root_namespace: int


@dataclass(frozen=True)
class MethodSignature:
    calling_convention: int
    generic_parameter_count: int
    return_type: Handle
    parameters: tuple[Handle, ...]
    #: Declared number of parameters; ``parameters`` holds only the first ones when a limit was given.
    parameter_count: int = 0


@dataclass(frozen=True)
class Method:
    flags: int
    name: int
    signature: int
    generic_parameters: tuple[int, ...]


@dataclass(frozen=True)
class TypeInstantiation:
    generic_type: Handle
    arguments: tuple[Handle, ...]


#: MethodAttributes.Static
METHOD_STATIC = 0x10


class MetadataReader:
    """Reader over one ``EmbeddedMetadata`` blob for the given layout.

    Every read charges ``meter`` (see :mod:`.budget`). The records a name needs are cached per offset,
    so entries that share a type or namespace decode it once.
    """

    def __init__(self, data, layout: Layout, meter: WorkMeter | None = None) -> None:
        self.reader = NativeReader(data)
        self.layout = layout
        self.meter = meter or WorkMeter()
        if self.reader.size < 8 or self.reader.u32(0) != SIGNATURE:
            raise ParseError("metadata blob has no NativeFormat metadata signature")
        self._strings = BoundedCache()
        self._type_headers = BoundedCache()
        self._type_generics = BoundedCache()
        self._namespace_headers = BoundedCache()
        self._methods = BoundedCache()
        self._signatures = BoundedCache()
        self._instantiations = BoundedCache()

    # primitive fields
    def _unsigned(self, offset: int) -> tuple[int, int]:
        return self.reader.decode_unsigned(offset)

    def _signed(self, offset: int) -> tuple[int, int]:
        return self.reader.decode_signed(offset)

    def handle_from_value(self, raw: int) -> Handle:
        bits = self.layout.handle_type_bits
        return Handle(raw & ((1 << bits) - 1), raw >> bits)

    def handle_from_token(self, token: int) -> Handle:
        shift = self.layout.token_shift
        return Handle((token & 0xFFFFFFFF) >> shift, token & self.layout.offset_mask)

    def _handle(self, offset: int) -> tuple[Handle, int]:
        raw, offset = self._unsigned(offset)
        return self.handle_from_value(raw), offset

    def _typed(self, offset: int) -> tuple[int, int]:
        raw, offset = self._unsigned(offset)
        return raw & self.layout.offset_mask, offset

    def _count(self, offset: int) -> tuple[int, int]:
        count, offset = self._unsigned(offset)
        if count > MAX_COLLECTION or count > self.reader.size - offset:
            raise ParseError(f"collection of {count} entries at {offset:#x} does not fit in the blob")
        return count, offset

    def _typed_collection(self, offset: int) -> tuple[tuple[int, ...], int]:
        count, offset = self._count(offset)
        self.meter.charge(count)
        values = []
        for _ in range(count):
            value, offset = self._typed(offset)
            values.append(value)
        return tuple(values), offset

    def _handle_collection(self, offset: int, limit: int | None = None) -> tuple[tuple[Handle, ...], int, int]:
        """``(the first min(count, limit) handles, declared count, next offset)``.

        With a limit the rest is not read, so callers use it only for a collection that ends its record.
        """
        count, offset = self._count(offset)
        wanted = count if limit is None else min(count, max(0, limit))
        self.meter.charge(wanted)
        values = []
        for _ in range(wanted):
            value, offset = self._handle(offset)
            values.append(value)
        return tuple(values), count, offset

    def _skip_collection(self, offset: int) -> int:
        count, offset = self._count(offset)
        self.meter.charge(count)
        for _ in range(count):
            offset = self.reader.skip_integer(offset)
        return offset

    def _skip_bytes(self, offset: int) -> int:
        count, offset = self._count(offset)
        self.reader.bytes_at(offset, count)
        return offset + count

    def _record(self, offset: int, what: str) -> int:
        if offset <= 0 or offset >= self.reader.size:
            raise ParseError(f"{what} handle offset {offset:#x} is nil or outside the metadata blob")
        self.meter.charge(1)
        return offset

    # records
    def string(self, offset: int) -> str:
        """A ``ConstantStringValue``; the nil handle is the empty string."""
        if offset == 0:
            return ""
        cached = self._strings.get(offset)
        if cached is None:
            cached = self.reader.decode_string(self._record(offset, "string"))[0]
            self.meter.charge(len(cached) >> 4)
            self._strings.put(offset, cached, len(cached))
        return cached

    def string_array(self, offset: int) -> tuple[Handle, ...]:
        return self._handle_collection(self._record(offset, "string array"))[0]

    def string_array_prefix(self, offset: int, limit: int) -> tuple[tuple[Handle, ...], int]:
        """The first ``limit`` handles of a ``ConstantStringArray`` and its declared length."""
        handles, count, _ = self._handle_collection(self._record(offset, "string array"), limit)
        return handles, count

    def scope_definitions(self) -> tuple[int, ...]:
        return self._typed_collection(4)[0]

    def scope_definition(self, offset: int) -> Scope:
        position = self._record(offset, "scope definition")
        _, position = self._unsigned(position)  # flags
        name, position = self._typed(position)
        _, position = self._unsigned(position)  # hash algorithm
        version = []
        for _ in range(4):
            part, position = self._unsigned(position)
            version.append(part & 0xFFFF)
        position = self._skip_bytes(position)  # public key
        _, position = self._typed(position)  # culture
        root, position = self._typed(position)
        return Scope(name, (version[0], version[1], version[2], version[3]), root)

    def scope_reference(self, offset: int) -> Scope:
        position = self._record(offset, "scope reference")
        _, position = self._unsigned(position)  # flags
        name, position = self._typed(position)
        version = []
        for _ in range(4):
            part, position = self._unsigned(position)
            version.append(part & 0xFFFF)
        return Scope(name, (version[0], version[1], version[2], version[3]), 0)

    def type_definition(self, offset: int) -> TypeDefinition:
        position = self._record(offset, "type definition")
        flags, position = self._unsigned(position)
        base_type, position = self._handle(position)
        namespace, position = self._typed(position)
        name, position = self._typed(position)
        _, position = self._unsigned(position)  # size
        _, position = self._unsigned(position)  # packing size
        enclosing, position = self._typed(position)
        nested, position = self._typed_collection(position)
        methods, position = self._typed_collection(position)
        position = self._skip_collection(position)  # fields
        position = self._skip_collection(position)  # properties
        position = self._skip_collection(position)  # events
        generic_parameters, position = self._typed_collection(position)
        return TypeDefinition(flags, base_type, namespace, name, enclosing, nested, methods, generic_parameters)

    def _type_header_at(self, offset: int) -> tuple[TypeHeader, int]:
        position = self._record(offset, "type definition")
        flags, position = self._unsigned(position)
        base_type, position = self._handle(position)
        namespace, position = self._typed(position)
        name, position = self._typed(position)
        _, position = self._unsigned(position)  # size
        _, position = self._unsigned(position)  # packing size
        enclosing, position = self._typed(position)
        return TypeHeader(flags, base_type, namespace, name, enclosing), position

    def type_header(self, offset: int) -> TypeHeader:
        """The fixed fields of a type definition (cached; the member collections are not read)."""
        cached = self._type_headers.get(offset)
        if cached is None:
            cached = self._type_header_at(offset)[0]
            self._type_headers.put(offset, cached)
        return cached

    def type_generic_parameters(self, offset: int) -> tuple[int, ...]:
        """A type definition's generic parameters (cached; the member collections are only skipped)."""
        cached = self._type_generics.get(offset)
        if cached is None:
            position = self._type_header_at(offset)[1]
            for _ in range(5):  # nested types, methods, fields, properties, events
                position = self._skip_collection(position)
            cached = self._typed_collection(position)[0]
            self._type_generics.put(offset, cached, len(cached))
        return cached

    def type_reference(self, offset: int) -> TypeReference:
        position = self._record(offset, "type reference")
        parent, position = self._handle(position)
        name, _ = self._typed(position)
        return TypeReference(parent, name)

    def type_specification(self, offset: int) -> Handle:
        return self._handle(self._record(offset, "type specification"))[0]

    def namespace_definition(self, offset: int) -> NamespaceDefinition:
        position = self._record(offset, "namespace definition")
        parent, position = self._handle(position)
        name, position = self._typed(position)
        types, position = self._typed_collection(position)
        position = self._skip_collection(position)  # type forwarders
        namespaces, _ = self._typed_collection(position)
        return NamespaceDefinition(parent, name, types, namespaces)

    def namespace_header(self, offset: int) -> NamespaceHeader:
        """The parent and name of a namespace definition (cached; its lists are not read)."""
        cached = self._namespace_headers.get(offset)
        if cached is None:
            position = self._record(offset, "namespace definition")
            parent, position = self._handle(position)
            name, _ = self._typed(position)
            cached = NamespaceHeader(parent, name)
            self._namespace_headers.put(offset, cached)
        return cached

    def namespace_reference(self, offset: int) -> NamespaceReference:
        position = self._record(offset, "namespace reference")
        parent, position = self._handle(position)
        name, _ = self._typed(position)
        return NamespaceReference(parent, name)

    def method_signature(self, offset: int, limit: int | None = None) -> MethodSignature:
        """A method signature; with ``limit`` only the first ``limit`` parameters are read (cached)."""
        key = (offset, limit)
        cached = self._signatures.get(key)
        if cached is None:
            position = self._record(offset, "method signature")
            convention, position = self._unsigned(position)
            generic_count, position = self._signed(position)
            return_type, position = self._handle(position)
            parameters, count, _ = self._handle_collection(position, limit)
            cached = MethodSignature(convention, generic_count, return_type, parameters, count)
            self._signatures.put(key, cached, len(parameters))
        return cached

    def method(self, offset: int) -> Method:
        cached = self._methods.get(offset)
        if cached is None:
            position = self._record(offset, "method")
            flags, position = self._unsigned(position)
            _, position = self._unsigned(position)  # impl flags
            name, position = self._typed(position)
            signature, position = self._typed(position)
            position = self._skip_collection(position)  # parameters
            generic_parameters, _ = self._typed_collection(position)
            cached = Method(flags, name, signature, generic_parameters)
            self._methods.put(offset, cached, len(generic_parameters))
        return cached

    def generic_parameter_name(self, offset: int) -> int:
        position = self._record(offset, "generic parameter")
        for _ in range(3):  # number, flags, kind
            _, position = self._unsigned(position)
        return self._typed(position)[0]

    def type_instantiation(self, offset: int) -> TypeInstantiation:
        cached = self._instantiations.get(offset)
        if cached is None:
            position = self._record(offset, "type instantiation")
            generic_type, position = self._handle(position)
            arguments = self._handle_collection(position)[0]
            cached = TypeInstantiation(generic_type, arguments)
            self._instantiations.put(offset, cached, len(arguments))
        return cached

    def single_handle(self, offset: int, what: str) -> Handle:
        """SZArray, Pointer and ByReference signatures: one type handle."""
        return self._handle(self._record(offset, what))[0]

    def array_signature(self, offset: int) -> tuple[Handle, int]:
        position = self._record(offset, "array signature")
        element, position = self._handle(position)
        rank, _ = self._signed(position)
        return element, rank

    def variable_number(self, offset: int) -> int:
        """TypeVariableSignature / MethodTypeVariableSignature: the variable's index."""
        return self._signed(self._record(offset, "type variable"))[0]

    def modified_type(self, offset: int) -> Handle:
        position = self._record(offset, "modified type")
        self.reader.u8(position)  # is optional
        _, position = self._handle(position + 1)  # modifier
        return self._handle(position)[0]
