"""Baseline parity rules for C# (see docs/rules/baseline.md): CODE_INJECTION, NOSQL_INJ (security),
SYNC_IO_IN_HANDLER (practices, low)."""
import re

from .common import (STRING_NODES, BoundaryTaint, TaintAnalyzer, call_arguments, enclosing, invocation_name, iter_nodes, line_of, make_finding,
                     node_text, resolve_values, type_core)

SCRIPT_METHODS = {"EvaluateAsync", "RunAsync", "Create"}
COMPILE_METHODS = {"CompileAssemblyFromSource", "CompileAssemblyFromSourceBatch", "CompileAssemblyFromFile"}
MONGO_METHODS = {"Find", "FindSync", "FindAsync", "FindOne", "FindOneAndUpdate", "FindOneAndUpdateAsync", "FindOneAndDelete",
                 "FindOneAndDeleteAsync", "FindOneAndReplace", "FindOneAndReplaceAsync", "DeleteMany", "DeleteManyAsync",
                 "DeleteOne", "DeleteOneAsync", "UpdateMany", "UpdateManyAsync", "UpdateOne", "UpdateOneAsync", "ReplaceOne",
                 "ReplaceOneAsync", "CountDocuments", "CountDocumentsAsync", "Count", "CountAsync", "Distinct", "DistinctAsync",
                 "Aggregate", "AggregateAsync", "Watch", "RunCommand", "RunCommandAsync"}
JS_OPERATORS = {"$where", "$function", "$accumulator"}  # server-side JavaScript operators
PARSERS = {"Parse", "TryParse", "Deserialize", "ReadFrom", "Create"}
TEXT_FILTER_TYPES = {"JsonFilterDefinition", "JsonCommand", "JsonPipelineStageDefinition", "JsonUpdateDefinition", "BsonJavaScript",
                     "BsonJavaScriptWithScope"}
DOC_TYPES = {"BsonDocument", "FilterDefinition", "BsonValue", "JObject", "JsonDocument", "Dictionary"}
COSMOS_QUERY_METHODS = {"GetItemQueryIterator", "GetItemQueryStreamIterator", "CreateDocumentQuery", "CreateDocumentQuery",
                        "ExecuteStoredProcedureAsync"}
SYNC_IO = {"ReadAllText", "ReadAllBytes", "ReadAllLines", "WriteAllText", "WriteAllBytes", "WriteAllLines",
           "AppendAllText", "Copy", "Move"}
ACTION_ATTR_RE = re.compile(r"\[(?:Http(?:Get|Post|Put|Patch|Delete)|Route)\b")


def _f(rule, node, sev, module, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = module
    return f


def _taint(taint, node, expr):
    scope = taint.scope_of(node)
    return taint.expr_taint(expr, taint.tainted(scope)) if scope is not None and expr is not None else None


def _unwrap(a):
    while a is not None and a.type in {"argument", "parenthesized_expression", "await_expression"}:
        a = next((c for c in a.children if c.is_named), None)
    return a


def _text_origin(taint, at, expr, src: bytes, depth: int = 3):
    """Origin if `expr` is, or parses into, query text that carries request data: a string built from it, a parser call
    (`BsonDocument.Parse(x)`, `BsonSerializer.Deserialize<T>(x)`), a text-defined filter (`new JsonFilterDefinition<T>(x)`),
    or a local holding one of these. A document built key by key from values (`new BsonDocument("name", x)`) is not."""
    expr = _unwrap(expr)
    if expr is None or depth < 0:
        return None
    t = expr.type
    if t in {"string_literal", "verbatim_string_literal", "raw_string_literal"}:
        return None
    if t == "invocation_expression":
        recv, name = invocation_name(expr, src)
        if name in PARSERS and (recv.split(".")[-1] in {"BsonDocument", "BsonSerializer", "JObject", "JsonDocument", "JsonNode",
                                                       "BsonArray", "JsonSerializer", "JsonConvert", "BsonValue"} or name == "Deserialize"):
            for a in call_arguments(expr)[:1]:
                o = _text_origin(taint, at, a, src, depth - 1)
                if o:
                    return o
            return None
    if t == "object_creation_expression":
        ct = expr.child_by_field_name("type")
        tn = type_core(node_text(ct, src)) if ct is not None else ""
        if tn in TEXT_FILTER_TYPES:
            for a in call_arguments(expr)[:1]:
                o = _text_origin(taint, at, a, src, depth - 1) or _taint(taint, at, a)
                if o:
                    return o
        return None
    if t == "identifier":
        vals = [v for v in resolve_values(expr, src) if v is not expr]
        if vals:
            docish = False
            for v in vals:
                o = _text_origin(taint, at, v, src, depth - 1)
                if o:
                    return o
                if v.type == "object_creation_expression" or (v.type == "invocation_expression" and invocation_name(v, src)[1] in PARSERS):
                    docish = True  # a document built or parsed from something that carried no request data
            if docish:
                return None
            return _taint(taint, at, expr)  # `s += x`, switch arms, helper results: the local holds text that carries it
        tp = taint._decl_type(node_text(expr, src), at)
        o = _taint(taint, at, expr)
        if o and tp in DOC_TYPES - {"Dictionary"}:
            return o  # a request-bound document used directly as the filter
        return o if o and tp in {None, "string", "String"} else None
    if t in {"interpolated_string_expression", "binary_expression", "member_access_expression", "element_access_expression",
             "conditional_expression"} or t == "invocation_expression":
        return _taint(taint, at, expr)
    return _taint(taint, at, expr) if t in {"switch_expression", "tuple_expression"} else None


def _is_text_built(expr, src: bytes, depth: int = 4) -> bool:
    """The filter argument is (or resolves, through locals, to) text assembled with concatenation / interpolation / Join."""
    if expr is None or depth < 0:
        return False
    for n in iter_nodes(expr):
        if n.type == "interpolated_string_expression" or (n.type == "binary_expression" and node_text(n.child_by_field_name("operator"), src) == "+"):
            return True
        if n.type == "invocation_expression" and invocation_name(n, src)[1] in {"Join", "Concat", "Format"}:
            return True
        if n.type == "identifier" and n is not expr or n is expr and n.type == "identifier":
            for v in resolve_values(n, src):
                if v is not n and _is_text_built(v, src, depth - 1):
                    return True
    return False


def analyze_security(root, src: bytes, code: str) -> list[dict]:
    has_script = "CSharpScript" in code or "CSharpCompilation" in code
    has_compile = "CompileAssemblyFrom" in code
    has_mongo = "MongoDB" in code
    has_cosmos = "Cosmos" in code or "DocumentClient" in code
    if not (has_script or has_mongo or has_compile or has_cosmos):
        return []
    taint = TaintAnalyzer(root, src)
    boundary = None
    out = []
    for n in iter_nodes(root):
        if n.type == "object_creation_expression" and (has_mongo or has_cosmos):
            ct = n.child_by_field_name("type")
            tn = type_core(node_text(ct, src)) if ct is not None else ""
            cargs = call_arguments(n)
            if has_mongo and tn == "BsonDocument" and len(cargs) >= 1:
                key = _unwrap(cargs[0])
                lit = node_text(key, src).strip('@"').lower() if key is not None and key.type in STRING_NODES else None
                if lit in JS_OPERATORS and len(cargs) >= 2:
                    origin = _taint(taint, n, cargs[1])
                    if origin:
                        out.append(_f("NOSQL_INJ", n, "high", "csharp-security", source=origin,
                                      guard="server-side JavaScript operator fed with request text", sink=f"MongoDB {lit} operator",
                                      reason="`$where` / `$function` run JavaScript inside the database: the caller's text becomes code."))
                elif lit is None and key is not None:
                    origin = _taint(taint, n, key)
                    if origin:  # the field name itself comes from the request: `{ "$ne": ... }` / `{ "$where": ... }`
                        out.append(_f("NOSQL_INJ", n, "medium", "csharp-security", source=origin,
                                      guard="document key chosen by the request", sink="MongoDB filter document",
                                      reason="A request-chosen key can be a query operator ($ne, $gt, $where) and changes what the filter matches."))
                continue
            if has_mongo and tn in {"BsonJavaScript", "BsonJavaScriptWithScope"} and cargs:
                origin = _taint(taint, n, cargs[0])
                if origin:
                    out.append(_f("NOSQL_INJ", n, "high", "csharp-security", source=origin,
                                  guard="request text becomes server-side JavaScript", sink=f"MongoDB {tn}",
                                  reason="JavaScript run by the database from caller text is code injection."))
                continue
            if has_cosmos and tn in {"QueryDefinition", "SqlQuerySpec", "CosmosQuery"} and cargs:
                origin = _taint(taint, n, cargs[0])
                if origin:
                    out.append(_f("NOSQL_INJ", n, "high", "csharp-security", source=origin,
                                  guard="query text built from request data (no WithParameter)", sink=f"Cosmos DB {tn}",
                                  reason="Quotes in the value change the query: read other documents or bypass the filter. Use WithParameter(...)."))
            continue
        if n.type != "invocation_expression":
            continue
        recv, name = invocation_name(n, src)
        args = call_arguments(n)
        if has_compile and name in COMPILE_METHODS and len(args) >= 2:
            origin = next((o for a in args[1:] if (o := _taint(taint, n, a))), None)
            if origin:  # ICodeCompiler / CodeDomProvider: C# source text compiled at runtime
                out.append(_f("CODE_INJECTION", n, "high", "csharp-security", source=origin,
                              guard="text compiled and loaded at runtime", sink=f"CodeDom compiler ({name})",
                              reason="The compiled assembly runs with the full rights of the process: remote code "
                                     "execution if the source text is attacker influenced."))
        if has_script and recv.split(".")[-1] in {"CSharpScript"} and name in SCRIPT_METHODS and args:
            origin = _taint(taint, n, args[0])
            out.append(_f("CODE_INJECTION", n, "high" if origin else "medium", "csharp-security",
                          source=origin or f"dynamic code passed to CSharpScript.{name}",
                          guard="text compiled and executed at runtime", sink=f"Roslyn scripting ({name})",
                          reason="Scripted C# runs with the full rights of the process: remote code execution if the "
                                 "text is attacker influenced. Use a fixed expression language or a sandbox."))
        if has_mongo and name in MONGO_METHODS and args:
            origin = None
            for a in args[:2] if name in {"RunCommand", "RunCommandAsync"} else args[:1]:
                origin = _text_origin(taint, n, a, src)
                if origin:
                    break
            weak = False
            if not origin:  # query text assembled from a caller-supplied value of a public method: no request source needed
                boundary = boundary or BoundaryTaint(root, src)
                for a in args[:2] if name in {"RunCommand", "RunCommandAsync"} else args[:1]:
                    origin = _text_origin(boundary, n, a, src) if _is_text_built(a, src) else None
                    if origin:
                        weak = True
                        break
            if origin:
                out.append(_f("NOSQL_INJ", n, "medium" if weak else "high", "csharp-security", source=origin,
                              guard="filter built from request text (JSON / string)", sink=f"MongoDB {name}",
                              reason="A filter parsed from caller text accepts operators like $ne / $where: "
                                     "authentication bypass and data exfiltration. Use Builders<T>.Filter."))
        if has_cosmos and name in COSMOS_QUERY_METHODS and args:
            a0 = _unwrap(args[0])
            if a0 is not None and a0.type in {"interpolated_string_expression", "binary_expression", "identifier", "invocation_expression"}:
                if a0.type == "identifier" and taint._decl_type(node_text(a0, src), n) in {"QueryDefinition", "FeedIterator"}:
                    continue
                if a0.type == "invocation_expression" and invocation_name(a0, src)[1] not in {"Format", "Concat", "Join", "Replace", "Trim"}:
                    continue
                origin = _taint(taint, n, a0)
                if origin:
                    out.append(_f("NOSQL_INJ", n, "high", "csharp-security", source=origin,
                                  guard="query text built from request data (no WithParameter)", sink=f"Cosmos DB {name}",
                                  reason="Quotes in the value change the query: read other documents or bypass the filter. Use parameters."))
    return out


def analyze_practices(root, src: bytes, code: str) -> list[dict]:
    if "Controller" not in code and "Map" not in code:
        return []
    out = []
    for n in iter_nodes(root):
        if n.type != "invocation_expression":
            continue
        recv, name = invocation_name(n, src)
        if recv.split(".")[-1] != "File" or name not in SYNC_IO:
            continue
        m = enclosing(n, {"method_declaration"})
        if m is None:
            continue
        mb = m.child_by_field_name("body")  # header up to the body: a route template `"{id}"` has a "{"
        header = src[m.start_byte:mb.start_byte].decode("utf-8", errors="ignore") if mb is not None             else node_text(m, src).split("{", 1)[0]
        cls = enclosing(m, {"class_declaration"})
        cls_head = node_text(cls, src).split("{", 1)[0] if cls is not None else ""
        if re.search(r"\basync\b", header) or ACTION_ATTR_RE.search(header) or \
                re.search(r":\s*(?:\w+\.)*(?:Controller|ControllerBase)\b", cls_head):
            out.append(_f("SYNC_IO_IN_HANDLER", n, "low", "csharp-practices", source=f"File.{name}(...) in a request handler",
                          guard="blocking I/O on a thread-pool thread", sink="request throughput",
                          reason=f"Use File.{name}Async (with await) so the thread is free for other requests."))
    return out
