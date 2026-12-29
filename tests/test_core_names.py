"""Type and method name formatting."""

from __future__ import annotations

import pytest
from naot_builder import H, MetadataBuilder, Ref, sample_metadata

from nativeaot_method_map.core import names as names_module
from nativeaot_method_map.core.errors import ParseError
from nativeaot_method_map.core.metadata import NIL, Handle, MetadataReader
from nativeaot_method_map.core.names import NameFormatter, TypeContext, clip, generic_suffix
from nativeaot_method_map.core.rtr import layout_for

LAYOUT = layout_for(16)


@pytest.fixture
def sample():
    return sample_metadata(LAYOUT)


@pytest.fixture
def fmt(sample):
    return NameFormatter(MetadataReader(sample.blob, LAYOUT))


def test_type_definition_names(sample, fmt):
    o = sample.offsets
    box = Handle(H.TypeDefinition, o["Box"])
    inner = Handle(H.TypeDefinition, o["Inner"])
    assert fmt.type_name(box) == "Demo.App.Box`1"
    assert fmt.type_name(box, qualify=False) == "Box`1"
    assert fmt.type_name(inner) == "Demo.App.Outer.Inner"
    assert fmt.type_name(inner, reflection=True) == "Demo.App.Outer+Inner"
    assert fmt.type_name(Handle(H.TypeDefinition, o["Console"])) == "System.Console"


def test_type_reference_names(sample, fmt):
    o = sample.offsets
    assert fmt.type_name(Handle(H.TypeReference, o["String"])) == "System.String"
    assert fmt.type_name(Handle(H.TypeReference, o["String"]), qualify=False) == "String"
    assert fmt.type_name(Handle(H.TypeReference, o["NestedRef"])) == "System.String.Nested"
    assert fmt.type_name(Handle(H.TypeReference, o["NestedRef"]), reflection=True) == "System.String+Nested"


def test_type_specifications_ignore_instantiation_arguments(sample, fmt):
    o = sample.offsets
    assert fmt.type_name(Handle(H.TypeSpecification, o["spec_box_int"])) == "Demo.App.Box`1"
    context = fmt.type_context(Handle(H.TypeSpecification, o["spec_box_int"]))
    assert context.type_arguments == (Handle(H.TypeReference, o["Int32"]),)
    assert fmt.parameters(o["sig_convert"], context) == "(Int32[], Int32&, Int32*, !!0)"


def test_type_context_of_definitions_and_references(sample, fmt):
    o = sample.offsets
    context = fmt.type_context(Handle(H.TypeDefinition, o["Box"]), (Handle(H.ConstantStringValue, 0),))
    assert context.type_arguments == (Handle(H.GenericParameter, o["T_param"]),)
    assert fmt.parameters(o["sig_get"], context) == "()"
    assert fmt.type_context(Handle(H.TypeReference, o["String"])) == TypeContext()
    assert fmt.parameters(o["sig_convert"], context) == "(T[], Int32&, Int32*, ?)"  # !!0 is a nil string handle


def test_signature_type_kinds():
    builder = MetadataBuilder(LAYOUT, scopes=0)
    int_ref = (H.TypeReference, builder.type_reference(None, "Int32"))
    text = builder.string("Arg")
    kinds = {
        "array2": (H.ArraySignature, builder.array(int_ref, 3)),
        "array1": (H.ArraySignature, builder.array(int_ref, 1)),
        "array_huge": (H.ArraySignature, builder.array(int_ref, 1000)),
        "tvar": (H.TypeVariableSignature, builder.variable(5)),
        "mvar": (H.MethodTypeVariableSignature, builder.variable(0)),
        "fnptr": (H.FunctionPointerSignature, builder.function_pointer(builder.method_signature())),
        "modified": (H.ModifiedType, builder.modified_type(int_ref, int_ref)),
        "string": (H.ConstantStringValue, text),
        "gp": (H.GenericParameter, builder.generic_parameter(0, "TKey")),
    }
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    names = {key: fmt.type_name(Handle(*value)) for key, value in kinds.items()}
    assert names == {"array2": "Int32[,,]", "array1": "Int32[*]", "array_huge": "Int32[*]", "tvar": "!5",
                     "mvar": "!!0", "fnptr": "", "modified": "Int32", "string": "Arg", "gp": "TKey"}
    method_context = TypeContext((), (Handle(H.ConstantStringValue, text),))
    assert fmt.type_name(Handle(*kinds["mvar"]), context=method_context) == "Arg"
    assert fmt.type_name(NIL) == "?"
    with pytest.raises(ParseError):
        fmt.type_name(Handle(H.Method, 4))


def test_self_referencing_specification_hits_the_depth_limit():
    builder = MetadataBuilder(LAYOUT, scopes=0)
    loop = Ref()
    loop.set(builder.type_specification((H.TypeSpecification, loop)))
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    with pytest.raises(ParseError):
        fmt.type_name(Handle(H.TypeSpecification, loop.offset))
    with pytest.raises(ParseError):
        fmt.namespace_and_assembly(Handle(H.TypeSpecification, loop.offset))


def test_namespace_cycles_and_depth():
    builder = MetadataBuilder(LAYOUT, scopes=0)
    first, second, ref_first = Ref(), Ref(), Ref()
    first.set(builder.namespace_definition((H.NamespaceDefinition, second), "A"))
    second.set(builder.namespace_definition((H.NamespaceDefinition, first), "B"))
    ref_first.set(builder.namespace_reference((H.NamespaceReference, ref_first), "R"))
    deep = 0
    for index in range(names_module.MAX_DEPTH + 3):
        deep = builder.namespace_definition((H.NamespaceDefinition, deep) if deep else None, f"N{index}")
    deep_ref = 0
    for index in range(names_module.MAX_DEPTH + 3):
        deep_ref = builder.namespace_reference((H.NamespaceReference, deep_ref) if deep_ref else None, f"R{index}")
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    for call in (lambda: fmt.namespace_definition_name(first.offset),
                 lambda: fmt.namespace_reference_name(ref_first.offset),
                 lambda: fmt.namespace_definition_name(deep), lambda: fmt.namespace_reference_name(deep_ref)):
        with pytest.raises(ParseError):
            call()


def test_namespace_and_assembly(sample, fmt):
    o = sample.offsets
    assert fmt.namespace_and_assembly(Handle(H.TypeDefinition, o["Inner"])) == ("Demo.App", "aotapp")
    assert fmt.namespace_and_assembly(Handle(H.TypeDefinition, o["Console"])) == ("System", "System.Console")
    assert fmt.namespace_and_assembly(Handle(H.TypeSpecification, o["spec_box_int"])) == ("Demo.App", "aotapp")
    assert fmt.namespace_and_assembly(Handle(H.TypeReference, o["NestedRef"])) == (
        "System", "System.Private.CoreLib")
    assert fmt.namespace_and_assembly(NIL) == ("", "")
    assert fmt.namespace_and_assembly(Handle(H.SZArraySignature, 4)) == ("", "")


def test_assembly_lookup_edge_cases():
    builder = MetadataBuilder(LAYOUT, scopes=0)
    orphan_ref = builder.type_reference(None, "Orphan")
    nil_scope = builder.namespace_reference((H.ScopeDefinition, 0), "Lib")  # a nil scope handle
    via_definition = builder.type_reference((H.NamespaceReference, nil_scope), "T")
    no_scope = builder.namespace_definition(None, "Loose")
    loose_type = builder.type_definition(no_scope, "L")
    global_type = builder.type_definition(0, "G")
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    assert fmt.namespace_and_assembly(Handle(H.TypeReference, orphan_ref)) == ("", "")
    assert fmt.namespace_and_assembly(Handle(H.TypeReference, via_definition)) == ("Lib", "")
    assert fmt.namespace_and_assembly(Handle(H.TypeDefinition, loose_type)) == ("Loose", "")
    assert fmt.namespace_and_assembly(Handle(H.TypeDefinition, global_type)) == ("", "")
    assert fmt.type_name(Handle(H.TypeDefinition, global_type)) == "G"


def test_reference_assembly_through_a_scope_definition():
    builder = MetadataBuilder(LAYOUT, scopes=1)
    root = Ref()
    scope = builder.scope_definition("Self", root, index=0)
    ns_ref = builder.namespace_reference((H.ScopeDefinition, scope), "Own")
    type_ref = builder.type_reference((H.NamespaceReference, ns_ref), "T")
    root.set(builder.namespace_definition((H.ScopeDefinition, scope), ""))
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    assert fmt.namespace_and_assembly(Handle(H.TypeReference, type_ref)) == ("Own", "Self")


def test_value_types(sample, fmt):
    o = sample.offsets
    assert fmt.is_value_type(o["Point"]) and not fmt.is_value_type(o["Box"])


def test_long_names_are_bounded(monkeypatch):
    monkeypatch.setattr(names_module, "MAX_NAME_CHARS", 10)
    builder = MetadataBuilder(LAYOUT, scopes=0)
    long_ref = (H.TypeReference, builder.type_reference(None, "VeryLongTypeName"))
    signature = builder.method_signature([long_ref] * 5)
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    assert fmt.type_name(Handle(*long_ref)) == "VeryLon..."
    assert fmt.parameters(signature, TypeContext()) == "(VeryLon..., ...)"


def test_clip_and_generic_suffix():
    assert clip("abc") == ("abc", False)
    text, clipped = clip("x" * (names_module.MAX_NAME_CHARS + 5))
    assert clipped and len(text) == names_module.MAX_NAME_CHARS and text.endswith("...")
    assert generic_suffix([], "<", ">") == "" and generic_suffix(["A", "B"], "<", ">") == "<A,B>"


def test_bounded_list_renders_only_what_fits(monkeypatch):
    monkeypatch.setattr(names_module, "MAX_NAME_CHARS", 20)
    rendered = []

    def render(item):
        rendered.append(item)
        return item

    assert names_module.bounded_list(["abcdefghij"] * 100, render, ",") == ["abcdefghij"] * 2 + ["..."]
    assert len(rendered) == 2
    assert names_module.bounded_list(["a", "b"], str, ",") == ["a", "b"]
    assert names_module.bounded_list(["a", "b"], str, ",", more=True) == ["a", "b", "..."]
    assert names_module.bounded_list([], str, ",") == []
    assert names_module.list_limit() == 22


@pytest.mark.parametrize("seed", range(40))
def test_bounded_list_property(monkeypatch, seed):
    import random

    monkeypatch.setattr(names_module, "MAX_NAME_CHARS", 64)
    rng = random.Random(seed)
    items = ["x" * rng.randrange(0, 40) for _ in range(rng.randrange(0, 300))]
    separator = rng.choice([",", ", "])
    calls = []
    parts = names_module.bounded_list(items, lambda item: calls.append(item) or item, separator)
    joined = separator.join(parts)
    assert len(joined) <= 64 + 40 + len(separator) + 3
    assert len(calls) <= names_module.list_limit()
    if parts and parts[-1] == "..." and len(calls) < len(items):
        assert parts[:-1] == items[:len(calls)]
    else:
        assert parts == items


def test_argument_names_and_parameters_read_a_bounded_prefix(monkeypatch):
    monkeypatch.setattr(names_module, "MAX_NAME_CHARS", 30)
    builder = MetadataBuilder(LAYOUT, scopes=0)
    int_ref = (H.TypeReference, builder.type_reference(None, "Int32"))
    signature = builder.method_signature([int_ref] * 5000)
    text = builder.string("Arg")
    md = MetadataReader(builder.finish(), LAYOUT)
    fmt = NameFormatter(md)
    parameters = fmt.parameters(signature, TypeContext())
    assert parameters.startswith("(Int32, Int32") and parameters.endswith(", ...)")
    assert len(md.method_signature(signature, names_module.list_limit()).parameters) == names_module.list_limit()
    handles = (Handle(H.ConstantStringValue, text),) * 3
    assert fmt.argument_names(handles, TypeContext()) == ["Arg"] * 3
    assert fmt.argument_names(handles, TypeContext(), more=True) == ["Arg"] * 3 + ["..."]


@pytest.mark.parametrize("chain", [1, 10, names_module.MAX_DEPTH - 1, names_module.MAX_DEPTH,
                                   names_module.MAX_DEPTH + 1])
def test_cached_names_keep_the_depth_limit(chain):
    """A cached name raises exactly where formatting it again from scratch would."""
    builder = MetadataBuilder(LAYOUT, scopes=0)
    namespace = builder.namespace_definition(None, "Ns")
    handle = (H.TypeDefinition, builder.type_definition(namespace, "Leaf"))
    for _ in range(chain):
        handle = (H.SZArraySignature, builder.single(handle))
    blob = builder.finish()
    warm = NameFormatter(MetadataReader(blob, LAYOUT))
    try:  # warm the cache when the name can be formatted at all
        warm.type_name(Handle(*handle))
    except ParseError:
        assert chain >= names_module.MAX_DEPTH
    for depth in (0, 1, 2, names_module.MAX_DEPTH - chain, names_module.MAX_DEPTH - chain + 1):
        if depth < 0:
            continue
        fresh = NameFormatter(MetadataReader(blob, LAYOUT))
        outcomes = []
        for formatter in (fresh, warm):
            try:
                outcomes.append(formatter.type_name(Handle(*handle), depth=depth))
            except ParseError:
                outcomes.append("error")
        assert outcomes[0] == outcomes[1], (chain, depth)


def test_cached_namespace_names_keep_the_depth_limit():
    builder = MetadataBuilder(LAYOUT, scopes=0)
    deep = 0
    for index in range(10):
        deep = builder.namespace_definition((H.NamespaceDefinition, deep) if deep else None, f"N{index}")
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    assert fmt.namespace_definition_name(deep) == ".".join(f"N{index}" for index in range(10))
    assert fmt.namespace_definition_name(deep, names_module.MAX_DEPTH - 9).startswith("N0")
    with pytest.raises(ParseError):
        fmt.namespace_definition_name(deep, names_module.MAX_DEPTH - 8)
    assert fmt.namespace_definition_name(0) == ""


def test_context_dependent_names_are_not_cached(sample, fmt):
    o = sample.offsets
    signature = fmt.md.method_signature(o["sig_convert"])
    u_var = signature.parameters[3]
    first = TypeContext((), (Handle(H.TypeReference, o["String"]),))
    second = TypeContext((), (Handle(H.TypeReference, o["Int32"]),))
    assert fmt.type_name(u_var, context=first) == "System.String"
    assert fmt.type_name(u_var, context=second) == "System.Int32"
    assert fmt.type_name(u_var) == "!!0"
    box = Handle(H.TypeDefinition, o["Box"])
    assert fmt.type_name(box) == fmt.type_name(box) == "Demo.App.Box`1"


@pytest.mark.parametrize("seed", range(40))
def test_bounded_list_property_bounds_the_work(monkeypatch, seed):
    """Items that render short or empty after much work stop the list as soon as long text would."""
    import random

    monkeypatch.setattr(names_module, "MAX_NAME_CHARS", 64)
    rng = random.Random(seed)
    items = [("x" * rng.randrange(0, 6), rng.randrange(0, 30)) for _ in range(rng.randrange(0, 400))]
    counter = [0]

    def render(item):
        counter[0] += item[1]
        return item[0]

    parts = names_module.bounded_list(items, render, ", ", steps=lambda: counter[0])
    largest = max((work for _, work in items), default=0)
    assert counter[0] <= 64 + largest
    texts = [text for text, _ in items]
    if parts != texts:
        assert parts[-1] == "..." and parts[:-1] == texts[:len(parts) - 1]


def _empty_chain(builder, depth):
    """``!0`` wrapped in ``depth`` modifiers: with ``!0`` bound to a function pointer it prints as nothing."""
    head = (H.TypeVariableSignature, builder.variable(0))
    for _ in range(depth):
        head = (H.ModifiedType, builder.modified_type(None, head))
    return head


def test_parameters_of_empty_rendering_chains_cost_a_bounded_number_of_steps():
    builder = MetadataBuilder(LAYOUT, scopes=0)
    function_pointer = builder.function_pointer(builder.method_signature([]))
    signature = builder.method_signature([_empty_chain(builder, 60)] * 3000)
    fmt = NameFormatter(MetadataReader(builder.finish(), LAYOUT))
    context = TypeContext((Handle(H.FunctionPointerSignature, function_pointer),))
    text = fmt.parameters(signature, context)
    assert text.startswith("(, , ") and text.endswith(", ...)")
    # Each parameter walks 62 type nodes; without weighing that work about 1000 of them were rendered.
    assert fmt.steps <= names_module.MAX_NAME_CHARS + 2 * names_module.MAX_DEPTH
    assert text.count(",") < 40
