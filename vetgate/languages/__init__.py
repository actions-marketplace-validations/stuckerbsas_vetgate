"""Language registry.

Each language package exposes:
  NAME: str                       language id (e.g. "csharp")
  EXTENSIONS: set[str]            file suffixes it owns (lower-case, with dot)
  FOCUSES: dict[str, str]         focus name -> module id (e.g. "security" -> "csharp-security")
  is_test_file(path) -> bool      test-file heuristic for that ecosystem
  accepts(path) -> bool           optional: narrower filter than the extension (e.g. only *_fixture files)
  MATCH_BY_NAME = True            optional: route by accepts() alone, any suffix (.env, .env.local, id_rsa)
  analyze(path, source_bytes, focuses, options) -> list[dict]   findings using vetgate.core.make_finding

Add a stack by creating vetgate/languages/<name>/ and listing it in LANGUAGE_PACKAGES.
"""
import importlib

LANGUAGE_PACKAGES = ["csharp", "razor", "nodejs", "html", "php", "db", "actions", "config"]
ALIASES = {"dotnetconfig": "config"}  # appsettings / web.config moved into the language-agnostic config pack (0.8)

_loaded: dict = {}


def get(name: str):
    name = ALIASES.get(name, name)
    if name not in _loaded:
        _loaded[name] = importlib.import_module(f"{__name__}.{name}")
    return _loaded[name]


def all_languages() -> list:
    return [get(n) for n in LANGUAGE_PACKAGES]


def for_path(path, langs=None):
    """The language pack that owns this file (extension + optional accepts() filter), or None."""
    suffix = path.suffix.lower()
    for lang in langs if langs is not None else all_languages():
        if getattr(lang, "MATCH_BY_NAME", False):
            if lang.accepts(path):
                return lang
        elif suffix in lang.EXTENSIONS and (not hasattr(lang, "accepts") or lang.accepts(path)):
            return lang
    return None


def by_extension(suffix: str):
    """Deprecated: prefer for_path(), which also applies accepts()."""
    suffix = suffix.lower()
    for lang in all_languages():
        if suffix in lang.EXTENSIONS:
            return lang
    return None
