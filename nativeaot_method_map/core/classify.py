"""Framework versus application classification by namespace and assembly name."""

from __future__ import annotations

#: Default prefixes: a namespace or assembly equal to one of these, or starting with it and a dot,
#: belongs to the framework.
DEFAULT_FRAMEWORK_PREFIXES = ("System", "Microsoft", "Internal", "Interop")
#: Framework assemblies whose names do not start with a default prefix.
FRAMEWORK_ASSEMBLIES = ("mscorlib", "netstandard")
MAX_PREFIXES = 256


def normalize_prefixes(values) -> tuple[str, ...]:
    """Clean a user-supplied prefix list: strings only, stripped, no trailing dots, no duplicates."""
    result = []
    for value in list(values or ())[:MAX_PREFIXES]:
        if not isinstance(value, str):
            continue
        text = value.strip().rstrip(".")
        if text and text not in result:
            result.append(text)
    return tuple(result)


def _matches(name: str, prefixes: tuple[str, ...]) -> bool:
    return any(name == prefix or name.startswith(prefix + ".") for prefix in prefixes)


def is_framework(namespace: str, assembly: str, prefixes: tuple[str, ...] = DEFAULT_FRAMEWORK_PREFIXES) -> bool:
    """Whether a method of a type in ``namespace`` declared by ``assembly`` is framework code."""
    if namespace and _matches(namespace, prefixes):
        return True
    if assembly and (_matches(assembly, prefixes) or assembly in FRAMEWORK_ASSEMBLIES):
        return True
    return False
