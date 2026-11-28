"""More csharp-practices rules (low): STRING_CONCAT_IN_LOOP, DISPOSABLE_NOT_DISPOSED, COUNT_INSTEAD_OF_ANY,
GC_COLLECT, FIRE_AND_FORGET_TASK, DEV_EXCEPTION_PAGE_UNGUARDED."""
import re

from .common import enclosing, invocation_name, iter_nodes, line_of, make_finding, node_text

LOOP_TYPES = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
DISPOSABLE_TYPES = {
    "SqlConnection", "NpgsqlConnection", "SqliteConnection", "MySqlConnection", "SqlCommand", "NpgsqlCommand",
    "FileStream", "StreamReader", "StreamWriter", "MemoryStream", "BinaryReader", "BinaryWriter",
    "HttpResponseMessage", "HttpRequestMessage", "Process", "Timer", "CancellationTokenSource", "SemaphoreSlim",
    "Aes", "RSA", "SHA256", "HMACSHA256", "ZipArchive", "GZipStream", "DeflateStream", "X509Certificate2",
}



def _string_locals(scope, src: bytes) -> set[str]:
    names = set()
    for n in iter_nodes(scope):
        if n.type == "variable_declaration":
            t = n.child_by_field_name("type")
            ttxt = node_text(t, src) if t is not None else ""
            for d in n.children:
                if d.type != "variable_declarator":
                    continue
                name = d.child_by_field_name("name")
                vals = [c for c in d.children if c.is_named and c is not name]
                if name is None:
                    continue
                if ttxt in {"string", "string?"} or (ttxt == "var" and vals and vals[-1].type in {
                        "string_literal", "interpolated_string_expression", "verbatim_string_literal"}):
                    names.add(node_text(name, src))
    return names


def _owned_by_using_or_escape(creation) -> bool:
    """True if the created object is disposed (using), returned, stored in a field/property, or passed on."""
    p = creation.parent
    while p is not None and p.type in {"parenthesized_expression", "cast_expression"}:
        p = p.parent
    if p is None:
        return True
    if p.type in {"argument", "return_statement", "arrow_expression_clause", "assignment_expression",
                  "initializer_expression", "anonymous_object_creation_expression", "yield_statement",
                  "using_statement", "lambda_expression"}:
        return True
    if p.type == "equals_value_clause" or p.type == "variable_declarator":
        decl = enclosing(creation, {"local_declaration_statement", "using_statement", "field_declaration",
                                    "property_declaration"})
        if decl is None or decl.type != "local_declaration_statement":
            return True
        return any(c.type == "using" or c.type == "await" or (not c.is_named and c.type == "using") for c in decl.children)
    return True


def _disposed_later(creation, src: bytes) -> bool:
    """The local is disposed, returned, stored or handed off later in the method (ownership moves)."""
    decl = enclosing(creation, {"variable_declarator"})
    method = enclosing(creation, {"method_declaration", "local_function_statement", "constructor_declaration",
                                  "lambda_expression", "accessor_declaration"})
    if decl is None or method is None:
        return True
    name_node = decl.child_by_field_name("name")
    if name_node is None:
        return True
    name = re.escape(node_text(name_node, src))
    rest = src[decl.end_byte:method.end_byte].decode("utf-8", errors="ignore")
    return bool(re.search(
        rf"using\s*\(\s*(?:var\s+\w+\s*=\s*)?{name}\b|\b{name}\s*\.\s*(?:Dispose|DisposeAsync|Close)\s*\(|"
        rf"\breturn\s+{name}\b|[(,]\s*{name}\s*[,)]|=\s*{name}\s*;|=>\s*{name}\b|\b{name}\s*\.\s*ConfigureAwait",
        rest))


def analyze_more(root, src: bytes) -> list[dict]:
    out: list[dict] = []
    string_locals_cache: dict[int, set[str]] = {}
    for n in iter_nodes(root):
        t = n.type
        if t == "assignment_expression":
            op = n.child_by_field_name("operator")
            left = n.child_by_field_name("left")
            if op is not None and node_text(op, src) == "+=" and left is not None and left.type == "identifier":
                loop = enclosing(n, LOOP_TYPES)
                method = enclosing(n, {"method_declaration", "local_function_statement", "constructor_declaration"})
                if loop is not None and method is not None:
                    locs = string_locals_cache.setdefault(method.id, _string_locals(method, src))
                    if node_text(left, src) in locs:
                        out.append(make_finding(
                            "STRING_CONCAT_IN_LOOP", line_of(n),
                            source=f"{node_text(left, src)} += ... inside a loop",
                            guard="repeated string concatenation instead of StringBuilder / string.Join",
                            sink="allocations / GC pressure",
                            reason="Each += copies the whole string (O(n^2)); use StringBuilder or string.Join.",
                        ))
        elif t == "object_creation_expression":
            ctype = n.child_by_field_name("type")
            tname = node_text(ctype, src).split(".")[-1].split("<")[0] if ctype is not None else ""
            if tname in DISPOSABLE_TYPES and not _owned_by_using_or_escape(n) and not _disposed_later(n, src):
                out.append(make_finding(
                    "DISPOSABLE_NOT_DISPOSED", line_of(n),
                    source=f"new {tname}(...) stored in a local without using",
                    guard="IDisposable not wrapped in using / await using",
                    sink="handles, sockets, connections",
                    reason=("Undisposed connections/streams leak until GC finalization (connection-pool exhaustion, "
                            "locked files). Declare it with `using var` / `await using var`."),
                ))
        elif t == "invocation_expression":
            recv, name = invocation_name(n, src)
            if name == "Collect" and recv.split(".")[-1] == "GC":
                out.append(make_finding(
                    "GC_COLLECT", line_of(n), source="GC.Collect()", guard="manual garbage collection",
                    sink="runtime performance",
                    reason="Forcing a full GC pauses all threads and usually hides a leak; remove it and fix ownership.",
                ))
            elif name == "Count" and n.parent is not None and n.parent.type == "binary_expression":
                ptxt = node_text(n.parent, src).replace(" ", "")
                if re.search(r"Count\(\)(?:>0|!=0|>=1)$", ptxt) or re.match(r"^(?:0<|0!=|1<=)", ptxt):
                    out.append(make_finding(
                        "COUNT_INSTEAD_OF_ANY", line_of(n), source=node_text(n.parent, src)[:60],
                        guard="Count() compared to 0 instead of Any()", sink="query / enumeration cost",
                        reason="Count() enumerates everything (or runs COUNT(*) in SQL); Any() stops at the first item.",
                    ))
            elif name == "Run" and recv.split(".")[-1] == "Task":
                parent = n.parent
                discarded = parent is not None and (
                    parent.type == "expression_statement"
                    or (parent.type == "assignment_expression" and node_text(parent.child_by_field_name("left"), src) == "_"))
                if discarded:
                    out.append(make_finding(
                        "FIRE_AND_FORGET_TASK", line_of(n), source="Task.Run(...) not awaited",
                        guard="background work with no await, error handling or host lifetime",
                        sink="unobserved exceptions / lost work",
                        reason=("Exceptions vanish and work is killed on shutdown; await it or use a hosted "
                                "service / background queue."),
                    ))
            elif name == "UseDeveloperExceptionPage":
                cond = enclosing(n, {"if_statement"})
                if cond is None or "IsDevelopment" not in node_text(cond.child_by_field_name("condition") or cond, src):
                    out.append(make_finding(
                        "DEV_EXCEPTION_PAGE_UNGUARDED", line_of(n),
                        source="app.UseDeveloperExceptionPage()", guard="not wrapped in if (env.IsDevelopment())",
                        sink="error pages in production",
                        reason="The developer page shows stack traces, source and config to anyone in production.",
                    ))
    return out
