"""Framework versus app classification."""

from __future__ import annotations

from nativeaot_method_map.core.classify import (DEFAULT_FRAMEWORK_PREFIXES, MAX_PREFIXES, is_framework,
                                                normalize_prefixes)


def test_defaults():
    assert DEFAULT_FRAMEWORK_PREFIXES == ("System", "Microsoft", "Internal", "Interop")
    assert is_framework("System", "")
    assert is_framework("System.Collections.Generic", "aotapp")
    assert is_framework("", "System.Private.CoreLib")  # global types such as <PrivateImplementationDetails>
    assert is_framework("Interop", "")
    assert is_framework("", "netstandard") and is_framework("", "mscorlib")
    assert not is_framework("Demo.App", "aotapp")
    assert not is_framework("SystemTools", "SystemTools")  # a prefix must end at a dot
    assert not is_framework("", "")


def test_custom_prefixes():
    prefixes = normalize_prefixes(["Newtonsoft.", " Demo ", "Demo", 7, "", None, "."])
    assert prefixes == ("Newtonsoft", "Demo")
    assert is_framework("Newtonsoft.Json", "x", prefixes)
    assert is_framework("Demo.App", "aotapp", prefixes)
    assert not is_framework("System.Text", "System.Text.Json", prefixes)


def test_normalize_limits_and_empty_input():
    assert normalize_prefixes(None) == ()
    many = normalize_prefixes([f"P{index}" for index in range(MAX_PREFIXES + 10)])
    assert len(many) == MAX_PREFIXES
