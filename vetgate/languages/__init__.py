"""Language registry.

Each language package exposes:
  NAME: str                       language id (e.g. "csharp")
  EXTENSIONS: set[str]            file suffixes it owns (lower-case, with dot)
  FOCUSES: dict[str, str]         focus name -> module id (e.g. "security" -> "csharp-security")
  is_test_file(path) -> bool      test-file heuristic for that ecosystem
  analyze(path, source_bytes, focuses, options) -> list[dict]   findings using vetgate.core.make_finding

Add a stack by creating vetgate/languages/<name>/ and listing it in LANGUAGE_PACKAGES.
"""
import importlib

LANGUAGE_PACKAGES = ["csharp"]  # next: "nodejs", "php"

_loaded: dict = {}


def get(name: str):
    if name not in _loaded:
        _loaded[name] = importlib.import_module(f"{__name__}.{name}")
    return _loaded[name]


def all_languages() -> list:
    return [get(n) for n in LANGUAGE_PACKAGES]


def by_extension(suffix: str):
    suffix = suffix.lower()
    for lang in all_languages():
        if suffix in lang.EXTENSIONS:
            return lang
    return None
