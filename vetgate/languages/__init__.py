"""Language registry.

Each language package exposes:
  NAME: str                       language id (e.g. "csharp")
  EXTENSIONS: set[str]            file suffixes it owns (lower-case, with dot)
  FOCUSES: dict[str, str]         focus name -> module id (e.g. "security" -> "csharp-security")
  is_test_file(path) -> bool      test-file heuristic for that ecosystem
  accepts(path) -> bool           optional: narrower filter than the extension (e.g. only appsettings*.json)
  analyze(path, source_bytes, focuses, options) -> list[dict]   findings using vetgate.core.make_finding

Add a stack by creating vetgate/languages/<name>/ and listing it in LANGUAGE_PACKAGES.
"""
import importlib

LANGUAGE_PACKAGES = ["csharp", "razor", "dotnetconfig", "nodejs", "html"]  # next: "php"

_loaded: dict = {}


def get(name: str):
    if name not in _loaded:
        _loaded[name] = importlib.import_module(f"{__name__}.{name}")
    return _loaded[name]


def all_languages() -> list:
    return [get(n) for n in LANGUAGE_PACKAGES]


def for_path(path, langs=None):
    """The language pack that owns this file (extension + optional accepts() filter), or None."""
    suffix = path.suffix.lower()
    for lang in langs if langs is not None else all_languages():
        if suffix in lang.EXTENSIONS and (not hasattr(lang, "accepts") or lang.accepts(path)):
            return lang
    return None


def by_extension(suffix: str):
    """Deprecated: prefer for_path(), which also applies accepts()."""
    suffix = suffix.lower()
    for lang in all_languages():
        if suffix in lang.EXTENSIONS:
            return lang
    return None
