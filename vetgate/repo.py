"""Repo-level helper checks (quality, low). They need every file at once, so they run from the CLI on a full scan,
never from the per-edit hook.

- DUPLICATE_HELPER   two functions with the same body (identifiers normalized) in different places
- HELPER_GRAB_BAG    a utils/helpers file or class with more than GRAB_BAG_MAX functions
- UNUSED_HELPER      a function in a utils/helpers file whose name appears nowhere else in the repo
- REINVENTED_STDLIB  a hand-written helper that the platform already provides
"""
import hashlib
import re
from collections import defaultdict
from pathlib import Path

from .core import make_finding

from .thresholds import DEFAULTS, MIN_DUP_LINES, MIN_DUP_TOKENS  # noqa: F401

GRAB_BAG_MAX = DEFAULTS["grab_bag_max"]
HELPER_FILE_RE = re.compile(r"(?i)util(?:s|ities)?|helpers?|^(?:common|misc|tools)$")
FN_TYPES = {
    "nodejs": {"function_declaration", "method_definition", "arrow_function", "function_expression"},
    "csharp": {"method_declaration", "local_function_statement"},
    "php": {"function_definition", "method_declaration"},
}
STDLIB = {
    "nodejs": {
        "deepclone": "structuredClone()", "clonedeep": "structuredClone()", "isempty": "!value?.length / Object.keys(o).length",
        "sleep": "timers/promises setTimeout", "delay": "timers/promises setTimeout", "uuid": "crypto.randomUUID()",
        "generateuuid": "crypto.randomUUID()", "flatten": "Array.prototype.flat()", "unique": "[...new Set(arr)]",
        "uniq": "[...new Set(arr)]", "padleft": "String.prototype.padStart()", "padstart": "String.prototype.padStart()",
        "isarray": "Array.isArray()", "includes": "Array.prototype.includes()", "groupby": "Object.groupBy()",
        "formatcurrency": "Intl.NumberFormat", "formatnumber": "Intl.NumberFormat", "formatdate": "Intl.DateTimeFormat",
        "range": "Array.from({length: n}, (_, i) => i)", "trim": "String.prototype.trim()",
        "chunk": "Array.from + slice (or lodash if already a dependency)",
    },
    "csharp": {
        "isnullorempty": "string.IsNullOrEmpty", "isnullorwhitespace": "string.IsNullOrWhiteSpace",
        "deepclone": "a record 'with' expression or serializer copy", "newguid": "Guid.NewGuid()",
        "generateguid": "Guid.NewGuid()", "tryparseint": "int.TryParse", "chunk": "Enumerable.Chunk",
        "distinctby": "Enumerable.DistinctBy", "maxby": "Enumerable.MaxBy", "minby": "Enumerable.MinBy",
        "tohex": "Convert.ToHexString", "frombase64": "Convert.FromBase64String", "tobase64": "Convert.ToBase64String",
        "clamp": "Math.Clamp", "combinepath": "Path.Combine", "sha256": "SHA256.HashData",
    },
    "php": {
        "startswith": "str_starts_with()", "endswith": "str_ends_with()", "contains": "str_contains()",
        "strcontains": "str_contains()", "isjson": "json_validate() (PHP 8.3)", "arrayflatten": "array_merge(...$arrays)",
        "generateuuid": "random_bytes() / a UUID library already in composer.json", "slugify": "Str::slug() (Laravel)",
        "isassoc": "array_is_list()", "isemail": "filter_var($v, FILTER_VALIDATE_EMAIL)",
        "isvalidemail": "filter_var($v, FILTER_VALIDATE_EMAIL)", "randomstring": "bin2hex(random_bytes(n))",
    },
}
NAME_FIELD = {"variable_declarator": "name"}


def _parse(path: Path, lang: str, src: bytes):
    if lang == "nodejs":
        from .languages.nodejs.common import parser_for
        return parser_for(path).parse(src).root_node
    if lang == "csharp":
        from .languages.csharp.common import cs_parser
        return cs_parser.parse(src).root_node
    if lang == "php" and not path.name.lower().endswith(".blade.php"):
        from .languages.php.common import parser as php_parser
        return php_parser.parse(src).root_node
    return None


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _fn_name(n, src: bytes) -> str | None:
    name = n.child_by_field_name("name")
    if name is None and n.type in {"arrow_function", "function_expression"} and n.parent is not None \
            and n.parent.type == "variable_declarator":
        name = n.parent.child_by_field_name("name")
    return src[name.start_byte:name.end_byte].decode("utf-8", "ignore") if name is not None else None


def _norm_body(body, src: bytes) -> str:
    """Body tokens with literals replaced; identifiers kept so only real copy-paste collides."""
    toks = []
    for n in _walk(body):
        if n.child_count:
            continue
        if n.type in {"string_fragment", "number", "integer_literal", "string_literal_content", "real_literal",
                                 "string_content", "integer", "float"}:
            toks.append("LIT")
        elif n.type != "comment":
            toks.append(src[n.start_byte:n.end_byte].decode("utf-8", "ignore"))
    return " ".join(toks)


def _f(rule, path, line, lang, **kw):
    f = make_finding(rule, line, severity="low", **kw)
    f["module"] = f"{lang}-quality"
    f["language"] = lang
    return str(path), f


def analyze(files: list[tuple[Path, str, bytes]], grab_bag_max: int | None = None) -> list[tuple[str, dict]]:
    grab_bag_max = grab_bag_max or GRAB_BAG_MAX
    out = []
    bodies = defaultdict(list)
    helpers = []  # (path, lang, name, line)
    corpus_parts = []
    for path, lang, src in files:
        if lang not in FN_TYPES:
            continue
        corpus_parts.append(src.decode("utf-8", "ignore"))
        root = _parse(path, lang, src)
        if root is None:
            continue
        is_helper_file = bool(HELPER_FILE_RE.search(path.stem))
        per_container = defaultdict(int)
        for n in _walk(root):
            if n.type not in FN_TYPES[lang]:
                continue
            name = _fn_name(n, src)
            body = n.child_by_field_name("body")
            line = n.start_point[0] + 1
            norm = _norm_body(body, src) if body is not None and \
                body.end_point[0] - body.start_point[0] + 1 >= MIN_DUP_LINES else ""
            if norm.count(" ") >= MIN_DUP_TOKENS:
                key = (lang, hashlib.sha1(norm.encode()).hexdigest())
                bodies[key].append((path, line, name or "<anonymous>"))
            if not name:
                continue
            hint = STDLIB[lang].get(name.lower().replace("_", ""))
            if hint:
                out.append(_f("REINVENTED_STDLIB", path, line, lang, source=f"{name}() hand-written",
                              guard="duplicates a built-in", sink="maintenance / edge-case bugs",
                              reason=f"Use {hint} instead of maintaining your own copy."))
            cls = n.parent
            while cls is not None and cls.type not in {"class_declaration", "class", "program", "compilation_unit"}:
                cls = cls.parent
            cname = _fn_name(cls, src) if cls is not None and cls.type.startswith("class") else None
            if is_helper_file or (cname and HELPER_FILE_RE.search(cname)):
                per_container[(cname or path.name, cls.start_point[0] + 1 if cname else 1)] += 1
                helpers.append((path, lang, name, line))
        for (cname, cline), count in per_container.items():
            if count > grab_bag_max:
                out.append(_f("HELPER_GRAB_BAG", path, cline, lang, source=f"{cname}: {count} helper functions",
                              guard=f"more than {grab_bag_max} helpers in one place", sink="cohesion",
                              reason="A catch-all helpers file grows forever and hides duplicates; split it by topic "
                                     "(stringUtils, dateUtils...) next to the code that uses it."))
    for (lang, _), places in bodies.items():
        if len(places) < 2:
            continue
        first = places[0]
        for path, line, name in places[1:]:
            out.append(_f("DUPLICATE_HELPER", path, line, lang,
                          source=f"{name}() has the same body as {first[2]}() in {Path(first[0]).name}:{first[1]}",
                          guard="copy-pasted logic", sink="maintenance (fixes applied to one copy only)",
                          reason="Keep one shared helper and call it from both places."))
    corpus = "\n".join(corpus_parts)
    counts = defaultdict(int)
    for m in re.finditer(r"[A-Za-z_]\w*", corpus):
        counts[m.group(0)] += 1
    for path, lang, name, line in helpers:
        if counts.get(name, 0) <= 1:
            out.append(_f("UNUSED_HELPER", path, line, lang, source=f"{name}() is never referenced",
                          guard="dead helper", sink="maintenance",
                          reason="Nothing in the repo calls it; delete it (git keeps the history)."))
    return out
