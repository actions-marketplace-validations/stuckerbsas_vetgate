"""Baseline parity rules for C# (see docs/rules/baseline.md): CODE_INJECTION, NOSQL_INJ (security),
SYNC_IO_IN_HANDLER (practices, low)."""
import re

from .common import TaintAnalyzer, call_arguments, enclosing, invocation_name, iter_nodes, line_of, make_finding, node_text

SCRIPT_METHODS = {"EvaluateAsync", "RunAsync", "Create"}
COMPILE_METHODS = {"CompileAssemblyFromSource", "CompileAssemblyFromSourceBatch", "CompileAssemblyFromFile"}
MONGO_METHODS = {"Find", "FindAsync", "FindOne", "FindOneAndUpdate", "FindOneAndUpdateAsync", "DeleteMany",
                 "DeleteManyAsync", "DeleteOne", "DeleteOneAsync", "UpdateMany", "UpdateManyAsync", "UpdateOne",
                 "UpdateOneAsync", "CountDocuments", "CountDocumentsAsync", "Aggregate"}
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


def analyze_security(root, src: bytes, code: str) -> list[dict]:
    has_script = "CSharpScript" in code or "CSharpCompilation" in code
    has_compile = "CompileAssemblyFrom" in code
    has_mongo = "MongoDB" in code
    if not (has_script or has_mongo or has_compile):
        return []
    taint = TaintAnalyzer(root, src)
    out = []
    for n in iter_nodes(root):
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
            a0 = args[0]
            txt = node_text(a0, src)
            origin = _taint(taint, n, a0)
            if not origin and a0.type == "invocation_expression" and re.match(r"BsonDocument\.Parse|BsonSerializer\.", txt):
                inner = call_arguments(a0)
                origin = _taint(taint, n, inner[0]) if inner else None
            if origin and (a0.type in {"identifier", "interpolated_string_expression", "binary_expression"} or
                           re.search(r"BsonDocument\.Parse|BsonSerializer\.Deserialize|\$\"", txt)):
                out.append(_f("NOSQL_INJ", n, "high", "csharp-security", source=origin,
                              guard="filter built from request text (JSON / string)", sink=f"MongoDB {name}",
                              reason="A filter parsed from caller text accepts operators like $ne / $where: "
                                     "authentication bypass and data exfiltration. Use Builders<T>.Filter."))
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
        header = node_text(m, src).split("{", 1)[0]
        cls = enclosing(m, {"class_declaration"})
        cls_head = node_text(cls, src).split("{", 1)[0] if cls is not None else ""
        if re.search(r"\basync\b", header) or ACTION_ATTR_RE.search(header) or \
                re.search(r":\s*(?:\w+\.)*(?:Controller|ControllerBase)\b", cls_head):
            out.append(_f("SYNC_IO_IN_HANDLER", n, "low", "csharp-practices", source=f"File.{name}(...) in a request handler",
                          guard="blocking I/O on a thread-pool thread", sink="request throughput",
                          reason=f"Use File.{name}Async (with await) so the thread is free for other requests."))
    return out
