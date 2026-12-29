"""Type and method name formatting from NativeFormat metadata.

The stack-trace form (``Namespace.Type.Method[GenericArgs](ParameterTypes)``) follows the runtime's
``MethodNameFormatter``, so it reads like the frames of a .NET exception stack trace. The symbol form
used for function names is ``Namespace.Outer+Inner::Method<GenericArgs>``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, TypeVar

from .budget import BoundedCache
from .errors import ParseError
from .metadata import NIL, Handle, HandleType, MetadataReader

#: Deepest type nesting followed while formatting one name.
MAX_DEPTH = 64
#: Longest name produced; longer names end in "..." and are counted as truncated.
MAX_NAME_CHARS = 2048

_T = TypeVar("_T")


@dataclass(frozen=True)
class TypeContext:
    """Generic arguments in scope: the owning type's and the method's."""

    type_arguments: tuple[Handle, ...] = ()
    method_arguments: tuple[Handle, ...] = ()


class NameFormatter:
    """Formats names from one metadata blob; raises :class:`ParseError` on malformed or cyclic data.

    Formatted type names that do not depend on a generic context, namespace names and assembly names
    are cached per handle, and every formatting step charges the reader's work meter.
    """

    def __init__(self, metadata: MetadataReader) -> None:
        self.md = metadata
        self.meter = metadata.meter
        self._texts = BoundedCache()
        self._types = BoundedCache()
        self._namespaces = BoundedCache()
        self._assemblies = BoundedCache()
        self._outermost = BoundedCache()
        #: Type nodes visited so far; :func:`bounded_list` weighs each item by the nodes it needed.
        self.steps = 0
        #: Parameter and generic argument lists cut so far (they end in ``...``); the pipeline compares it
        #: before and after one entry to count that entry's name as shortened.
        self.lists_cut = 0

    def text(self, offset: int) -> str:
        """A metadata string, limited to :data:`MAX_NAME_CHARS` so formatted names stay bounded."""
        cached = self._texts.get(offset)
        if cached is None:
            cached = clip(self.md.string(offset))[0]
            self._texts.put(offset, cached, len(cached))
        return cached

    # context
    def type_context(self, owning_type: Handle, method_arguments: tuple[Handle, ...] = ()) -> TypeContext:
        arguments: tuple[Handle, ...] = ()
        kind = owning_type.kind
        if kind == HandleType.TypeDefinition:
            arguments = tuple(Handle(HandleType.GenericParameter, offset)
                              for offset in self.md.type_generic_parameters(owning_type.offset))
        elif kind == HandleType.TypeSpecification:
            signature = self.md.type_specification(owning_type.offset)
            if signature.kind == HandleType.TypeInstantiationSignature:
                arguments = self.md.type_instantiation(signature.offset).arguments
        return TypeContext(arguments, method_arguments)

    # types
    def type_name(self, handle: Handle, qualify: bool = True, reflection: bool = False,
                  context: TypeContext = TypeContext(), depth: int = 0) -> str:
        """The name of a type handle (namespace qualified when ``qualify``; ``+`` for nesting with ``reflection``).

        The result is at most :data:`MAX_NAME_CHARS` long.
        """
        return self._type(handle, qualify, reflection, context, depth)[0]

    def _type(self, handle: Handle, qualify: bool, reflection: bool, context: TypeContext,
              depth: int) -> tuple[str, int, bool]:
        """``(name, height, contextual)``: ``height`` is how many nesting levels the name used below
        ``depth``; ``contextual`` tells whether it depends on ``context`` (such names are not cached)."""
        if depth > MAX_DEPTH:
            raise ParseError("type name nesting exceeds the depth limit")
        self.meter.charge(1)
        self.steps += 1
        if handle.is_nil:
            return "?", 0, False
        key = (handle, qualify, reflection)
        cached = self._types.get(key)
        if cached is not None:
            text, height = cached
            if depth + height > MAX_DEPTH:  # the same outcome as formatting it again at this depth
                raise ParseError("type name nesting exceeds the depth limit")
            return text, height, False
        text, height, contextual = self._format_type(handle, qualify, reflection, context, depth)
        text = clip(text)[0]
        if not contextual:
            self._types.put(key, (text, height), len(text))
        return text, height, contextual

    def _format_type(self, handle: Handle, qualify: bool, reflection: bool, context: TypeContext,
                     depth: int) -> tuple[str, int, bool]:
        md = self.md
        kind = handle.kind
        nested = depth + 1

        def inner(child: Handle, child_qualify: bool = qualify) -> tuple[str, int, bool]:
            text, height, contextual = self._type(child, child_qualify, reflection, context, nested)
            return text, height + 1, contextual

        if kind == HandleType.TypeDefinition:
            definition = md.type_header(handle.offset)
            name = self.text(definition.name)
            if definition.enclosing_type:
                outer, height, contextual = inner(Handle(HandleType.TypeDefinition, definition.enclosing_type))
                return outer + ("+" if reflection else ".") + name, height, contextual
            if qualify and definition.namespace:
                namespace, parts = self._namespace(definition.namespace, nested, False)
                if namespace:
                    return namespace + "." + name, parts, False
                return name, parts, False
            return name, 0, False
        if kind == HandleType.TypeReference:
            reference = md.type_reference(handle.offset)
            name = self.text(reference.name)
            parent = reference.parent
            if not parent.is_nil:
                if parent.kind != HandleType.NamespaceReference:
                    outer, height, contextual = inner(parent)
                    return outer + ("+" if reflection else ".") + name, height, contextual
                if qualify:
                    namespace, parts = self._namespace(parent.offset, nested, True)
                    if namespace:
                        return namespace + "." + name, parts, False
                    return name, parts, False
            return name, 0, False
        if kind == HandleType.TypeSpecification:
            return inner(md.type_specification(handle.offset))
        if kind == HandleType.TypeInstantiationSignature:
            # Like the runtime's stack traces, the instantiation arguments of a type are not shown.
            return inner(md.type_instantiation(handle.offset).generic_type)
        if kind == HandleType.SZArraySignature:
            text, height, contextual = inner(md.single_handle(handle.offset, "array signature"))
            return text + "[]", height, contextual
        if kind == HandleType.ArraySignature:
            element, rank = md.array_signature(handle.offset)
            suffix = "[" + ("," * (rank - 1) if 1 < rank <= 32 else "*") + "]"
            text, height, contextual = inner(element)
            return text + suffix, height, contextual
        if kind == HandleType.PointerSignature:
            text, height, contextual = inner(md.single_handle(handle.offset, "pointer signature"), False)
            return text + "*", height, contextual
        if kind == HandleType.ByReferenceSignature:
            text, height, contextual = inner(md.single_handle(handle.offset, "byref signature"), False)
            return text + "&", height, contextual
        if kind == HandleType.TypeVariableSignature:
            number = md.variable_number(handle.offset)
            if 0 <= number < len(context.type_arguments):
                return inner(context.type_arguments[number])[0:2] + (True,)
            return f"!{number}", 0, True
        if kind == HandleType.MethodTypeVariableSignature:
            number = md.variable_number(handle.offset)
            if 0 <= number < len(context.method_arguments):
                return inner(context.method_arguments[number])[0:2] + (True,)
            return f"!!{number}", 0, True
        if kind == HandleType.GenericParameter:
            return self.text(md.generic_parameter_name(handle.offset)), 0, False
        if kind == HandleType.ConstantStringValue:
            return self.text(handle.offset), 0, False
        if kind == HandleType.FunctionPointerSignature:
            return "", 0, False  # the runtime prints function pointer types as empty text
        if kind == HandleType.ModifiedType:
            return inner(md.modified_type(handle.offset))
        raise ParseError(f"unexpected handle type {kind:#x} in a type position")

    def namespace_definition_name(self, offset: int, depth: int = 0) -> str:
        return self._namespace(offset, depth, False)[0]

    def namespace_reference_name(self, offset: int, depth: int = 0) -> str:
        return self._namespace(offset, depth, True)[0]

    def _namespace(self, offset: int, depth: int, reference: bool) -> tuple[str, int]:
        """``(dotted name, number of namespace records walked)``; cached per offset.

        Walking ``n`` records from ``depth`` needs ``depth + n - 1 <= MAX_DEPTH``, the same rule the
        type nesting follows, so a cached name raises exactly where a fresh walk would.
        """
        if not offset:
            return "", 0
        key = (reference, offset)
        cached = self._namespaces.get(key)
        if cached is None:
            cached = self._walk_namespace(offset, reference)
            self._namespaces.put(key, cached, len(cached[0]))
        if depth + cached[1] - 1 > MAX_DEPTH:
            raise ParseError("namespace nesting exceeds the depth limit")
        return cached

    def _walk_namespace(self, offset: int, reference: bool) -> tuple[str, int]:
        parts = []
        seen = set()
        own_kind = HandleType.NamespaceReference if reference else HandleType.NamespaceDefinition
        while offset and len(seen) <= MAX_DEPTH:
            if offset in seen:
                raise ParseError("namespace reference cycle" if reference else "namespace definition cycle")
            seen.add(offset)
            namespace = self.md.namespace_reference(offset) if reference else self.md.namespace_header(offset)
            name = self.text(namespace.name)
            if name:
                parts.append(name)
            parent = namespace.parent
            offset = parent.offset if parent.kind == own_kind else 0
        if offset:
            raise ParseError("namespace nesting exceeds the depth limit")
        return clip(".".join(reversed(parts)))[0], len(seen)

    # classification helpers
    def namespace_and_assembly(self, handle: Handle, depth: int = 0) -> tuple[str, str]:
        """The namespace of the outermost type and the name of the assembly that declares it."""
        cached = self._outermost.get(handle)
        if cached is None:
            cached = self._namespace_and_assembly(handle)
            self._outermost.put(handle, cached, len(cached[0]) + len(cached[1]))
        return cached

    def _namespace_and_assembly(self, handle: Handle) -> tuple[str, str]:
        md = self.md
        for _ in range(MAX_DEPTH):
            self.meter.charge(1)
            kind = handle.kind
            if handle.is_nil:
                return "", ""
            if kind == HandleType.TypeDefinition:
                definition = md.type_header(handle.offset)
                if definition.enclosing_type:
                    handle = Handle(HandleType.TypeDefinition, definition.enclosing_type)
                    continue
                return (self.namespace_definition_name(definition.namespace) if definition.namespace else "",
                        self._assembly(definition.namespace, False))
            if kind == HandleType.TypeReference:
                reference = md.type_reference(handle.offset)
                if not reference.parent.is_nil and reference.parent.kind != HandleType.NamespaceReference:
                    handle = reference.parent
                    continue
                if reference.parent.is_nil:
                    return "", ""
                return (self.namespace_reference_name(reference.parent.offset),
                        self._assembly(reference.parent.offset, True))
            if kind == HandleType.TypeSpecification:
                handle = md.type_specification(handle.offset)
                continue
            if kind == HandleType.TypeInstantiationSignature:
                handle = md.type_instantiation(handle.offset).generic_type
                continue
            return "", ""
        raise ParseError("type nesting exceeds the depth limit")

    def _assembly(self, offset: int, reference: bool) -> str:
        key = (reference, offset)
        cached = self._assemblies.get(key)
        if cached is None:
            cached = self._reference_assembly(offset) if reference else self._definition_assembly(offset)
            self._assemblies.put(key, cached, len(cached))
        return cached

    def _definition_assembly(self, offset: int) -> str:
        seen = set()
        while offset and offset not in seen and len(seen) <= MAX_DEPTH:
            seen.add(offset)
            namespace = self.md.namespace_header(offset)
            parent = namespace.parent
            if parent.kind == HandleType.ScopeDefinition and not parent.is_nil:
                return self.text(self.md.scope_definition(parent.offset).name)
            offset = parent.offset if parent.kind == HandleType.NamespaceDefinition else 0
        return ""

    def _reference_assembly(self, offset: int) -> str:
        seen = set()
        while offset and offset not in seen and len(seen) <= MAX_DEPTH:
            seen.add(offset)
            namespace = self.md.namespace_reference(offset)
            parent = namespace.parent
            if parent.kind == HandleType.ScopeReference and not parent.is_nil:
                return self.text(self.md.scope_reference(parent.offset).name)
            if parent.kind == HandleType.ScopeDefinition and not parent.is_nil:
                return self.text(self.md.scope_definition(parent.offset).name)
            offset = parent.offset if parent.kind == HandleType.NamespaceReference else 0
        return ""

    def is_value_type(self, definition_offset: int) -> bool:
        """Whether a type definition derives from System.ValueType or System.Enum."""
        base = self.md.type_header(definition_offset).base_type
        if base.is_nil:
            return False
        return self.type_name(base, reflection=True) in ("System.ValueType", "System.Enum")

    # methods
    def parameters(self, signature_offset: int, context: TypeContext) -> str:
        """``(A, B, ...)``; only as many parameters are read and formatted as fit in a name."""
        signature = self.md.method_signature(signature_offset, list_limit())
        parts = bounded_list(signature.parameters, lambda parameter: self.type_name(
            parameter, qualify=False, context=context), ", ", signature.parameter_count > len(signature.parameters),
            self._steps, self._cut)
        return "(" + ", ".join(parts) + ")"

    def argument_names(self, handles: tuple[Handle, ...], context: TypeContext, more: bool = False) -> list[str]:
        """Generic argument names; formatting stops once they no longer fit in a name."""
        return bounded_list(handles, lambda handle: self.type_name(handle, context=context), ",", more, self._steps,
                            self._cut)

    def _steps(self) -> int:
        return self.steps

    def _cut(self) -> None:
        self.lists_cut += 1


def list_limit() -> int:
    """Most list items worth reading for one name: every item adds at least one separator character."""
    return MAX_NAME_CHARS + 2


def bounded_list(items: Iterable[_T], render: Callable[[_T], str], separator: str, more: bool = False,
                 steps: Callable[[], int] | None = None, cut: Callable[[], None] | None = None) -> list[str]:
    """Render ``items`` in order until their weight passes :data:`MAX_NAME_CHARS`.

    This is the one place that bounds a list inside a name (generic arguments, parameters): items past
    the limit are never rendered, and a final ``"..."`` marks that the list was cut (also when ``more``
    says the caller read only a prefix). Every cut calls ``cut()``: a cut list can leave the whole name
    shorter than :data:`MAX_NAME_CHARS` (items weighed by work print as little or nothing), so
    :func:`clip` alone would not see it, and the caller counts the name as shortened from this signal.

    An item weighs its text length plus its separator; with ``steps`` (a counter of the formatting
    work done so far) it weighs at least the work its rendering took. So items that render as short or
    empty text after a long walk (modifier chains, function pointers, which print as nothing) cannot
    make one list cost more than about :data:`MAX_NAME_CHARS` steps plus one item.
    """
    parts: list[str] = []
    total = 0
    for item in items:
        if total > MAX_NAME_CHARS:
            more = True
            break
        before = steps() if steps is not None else 0
        text = render(item)
        parts.append(text)
        work = steps() - before if steps is not None else 0
        total += max(len(text), work) + len(separator)
    if more:
        parts.append("...")
        if cut is not None:
            cut()
    return parts


def clip(name: str) -> tuple[str, bool]:
    """``name`` limited to :data:`MAX_NAME_CHARS`; the flag tells whether it was shortened."""
    if len(name) <= MAX_NAME_CHARS:
        return name, False
    return name[:MAX_NAME_CHARS - 3] + "...", True


def generic_suffix(arguments: list[str], open_bracket: str, close_bracket: str) -> str:
    """``<A,B>``; pass names from :meth:`NameFormatter.argument_names` so the list is already bounded."""
    return open_bracket + ",".join(arguments) + close_bracket if arguments else ""


__all__ = ["NIL", "NameFormatter", "TypeContext", "bounded_list", "clip", "generic_suffix", "list_limit"]
