"""csharp-security: Zip Slip. PATH_TRAVERSAL where the untrusted name is an archive entry name (`entry.FullName`)
that reaches a file-system call without a check that the resolved path stays inside the extraction directory.

The finding is reported on the line where the entry name is read (that is where the fix goes: reduce it to a file
name or check the resolved path), the sink is named in the finding.
"""
import re

from .common import (
    FUNCTION_LIKE, TaintAnalyzer, call_arguments, declared_type_names, enclosing, invocation_name, iter_nodes, line_of,
    make_finding, node_text, short,
)
from .security import PATH_GUARD_PATTERNS, PATH_REASON, _path_sink_args

TRIGGERS = ("ZipArchive", "ZipFile", "ZipEntry", "TarEntry", "TarReader", "IArchiveEntry", "ZipInputStream",
            "TarInputStream", "ExtractToFile")
# declared entry types -> the property that holds the path inside the archive
ENTRY_PROPS = {"ZipArchiveEntry": {"FullName", "Key"}, "ZipEntry": {"Name"}, "TarEntry": {"Name"},
               "TarArchiveEntry": {"Name"}, "IArchiveEntry": {"Key"}, "TarEntry2": {"Name"}}
ARCHIVE_RE = re.compile(r"\b(?:ZipArchive|ZipFile|ZipInputStream|TarInputStream|TarReader|ZipArchiveReader)\b")
SINK_METHODS = {"ExtractToFile"}
# writes and opens that create or overwrite files; File.Exists and friends are not sinks here
WRITE_SINK_RE = re.compile(
    r"^(?:File\.(?!Exists\b|GetLastWrite|GetCreation|GetAttributes|ReadAll|ReadLines|OpenRead\b)\w+|"
    r"Directory\.(?!Exists\b|GetFiles|GetDirectories|EnumerateFiles|EnumerateDirectories)\w+|"
    r"new (?:FileStream|FileInfo|DirectoryInfo|StreamWriter)|\w*\.?ExtractToFile)")
GUARD_CALL_RE = re.compile(r"(?i)^(?:validate|ensure|assert|throwif|guard|verify|check|issubpath|isinside|issafe)")
EXIT_TYPES = {"return_statement", "throw_statement", "break_statement", "continue_statement"}
SOURCE_TAG = "archive entry name"
ORIGIN_RE = re.compile(r"^archive entry name '([^']+)' \(line (\d+)\)")


def hints_for(code: str) -> bool:
    return any(k in code for k in TRIGGERS)


def _entry_props(node, recv: str, src: bytes) -> set[str]:
    """Properties of `recv` that hold an archive-internal path, when `recv` is declared as an archive entry."""
    if not re.fullmatch(r"\w+", recv):
        return set()
    # `foreach (var e in archive.Entries)`: the loop variable takes the type from the collection
    scope = enclosing(node, FUNCTION_LIKE) or node
    for f in iter_nodes(scope):
        if f.type != "foreach_statement":
            continue
        left, right = f.child_by_field_name("left"), f.child_by_field_name("right")
        if left is None or node_text(left, src) != recv:
            continue
        ftype = f.child_by_field_name("type")
        ttxt = node_text(ftype, src).split(".")[-1] if ftype is not None else "var"
        if ttxt in ENTRY_PROPS:
            return ENTRY_PROPS[ttxt]
        rtxt = node_text(right, src) if right is not None else ""
        m = re.match(r"\s*(\w+)\s*\.\s*Entries\b", rtxt) or re.match(r"\s*(\w+)\s*\.\s*Entries\b", rtxt.lstrip("("))
        if m and any(ARCHIVE_RE.search(t) for t in declared_type_names(f, m.group(1), src)):
            return {"FullName"}
    for t in declared_type_names(node, recv, src):
        last = re.sub(r"[^\w.].*$", "", t).split(".")[-1]
        if last in ENTRY_PROPS:
            return ENTRY_PROPS[last]
        m = re.match(r"new\s+(?:[\w.]+\.)?(\w+)", t)
        if m and m.group(1) in ENTRY_PROPS:
            return ENTRY_PROPS[m.group(1)]
    return set()


class EntryTaint(TaintAnalyzer):
    """Taint engine whose only source is the path property of an archive entry. The origin names the line where the
    entry name is read."""

    def expr_taint(self, expr, taint):
        if expr.type == "member_access_expression":
            name = expr.child_by_field_name("name")
            recv = expr.child_by_field_name("expression")
            if name is not None and recv is not None and node_text(name, self.src) in _entry_props(
                    expr, node_text(recv, self.src), self.src):
                return f"{SOURCE_TAG} '{short(node_text(expr, self.src), 40)}' (line {line_of(expr)})"
        if expr.type == "invocation_expression":
            _, name = invocation_name(expr, self.src)
            if name in {"Substring", "Split"} and re.search(r"LastIndexOf|LastOrDefault|Last\(", node_text(expr, self.src)):
                return None  # keeps only the last segment (the file name)
        hit = super().expr_taint(expr, taint)
        return hit if hit and SOURCE_TAG in hit else None


def _ids(node, src: bytes) -> set[str]:
    return {node_text(n, src) for n in iter_nodes(node) if n.type == "identifier"}


def _exits(branch) -> bool:
    return branch is not None and any(n.type in EXIT_TYPES or n.type == "throw_expression" for n in iter_nodes(branch))


def _guarded(sink, scope, tainted_names: set[str], src: bytes) -> bool:
    """A containment check on a value derived from the entry name encloses the sink or precedes it and leaves the
    method / iteration when it fails."""
    body = scope.child_by_field_name("body") or scope
    for n in iter_nodes(body, FUNCTION_LIKE):
        if n.type == "if_statement":
            cond = n.child_by_field_name("condition")
            if cond is None or not (_ids(cond, src) & tainted_names):
                continue
            ctext = node_text(cond, src)
            if not any(p.search(ctext) for p in PATH_GUARD_PATTERNS):
                continue
            cons, alt = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
            if any(sink.start_byte >= b.start_byte and sink.end_byte <= b.end_byte for b in (cons, alt) if b is not None):
                return True
            if n.end_byte <= sink.start_byte and (_exits(cons) or _exits(alt)):
                return True
        elif n.type == "invocation_expression" and n.end_byte <= sink.start_byte:
            _, name = invocation_name(n, src)
            if GUARD_CALL_RE.match(name or "") and any(_ids(a, src) & tainted_names for a in call_arguments(n)):
                return True
    return False


def analyze(root, src: bytes, code: str) -> list[dict]:
    if not hints_for(code):
        return []
    kt = EntryTaint(root, src)
    kt.sink_kind = "path"  # extraction targets are file paths
    out, seen = [], set()
    for node in iter_nodes(root):
        if node.type not in {"invocation_expression", "object_creation_expression"}:
            continue
        hit = _path_sink_args(node, src)
        if hit is None and node.type == "invocation_expression":
            recv, name = invocation_name(node, src)
            args = call_arguments(node)
            if name in SINK_METHODS and args:
                hit = (f"{recv.split('.')[-1] or 'entry'}.{name}", args[:1])
        if hit is None or not WRITE_SINK_RE.match(hit[0]):
            continue
        label, args = hit
        scope = enclosing(node, FUNCTION_LIKE)
        if scope is None:
            continue
        tainted = kt.tainted(scope)
        origin = next((o for a in args if (o := kt.expr_taint(a, tainted))), None)
        if not origin:
            continue
        names = {k for k, v in tainted.items() if SOURCE_TAG in v}
        if _guarded(node, scope, names, src):
            continue
        m = ORIGIN_RE.match(origin)
        if m and "-> passed to" not in origin:
            line, key = int(m.group(2)), ("src", int(m.group(2)))
        else:  # the name arrived through a same-file helper parameter: report where it is used
            line, key = line_of(node), ("sink", line_of(node))
        if key in seen:
            continue
        seen.add(key)
        out.append(make_finding(
            "PATH_TRAVERSAL", line, severity="high",
            source=origin, guard="no check that the resolved path stays inside the extraction directory "
                                 "(Path.GetFullPath + StartsWith(base), or Path.GetFileName)",
            sink=f"file system ({label}) at line {line_of(node)}",
            reason="An archive entry name can contain '../' or be rooted, so extracting it with the name taken from "
                   "the archive writes files outside the target folder (Zip Slip): code execution or "
                   "configuration overwrite. " + PATH_REASON))
    return out
