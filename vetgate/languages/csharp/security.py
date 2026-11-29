"""csharp-security: high-signal, intra-file security rules (medium/high).

Every finding carries source / guard / sink / reason so a developer or reviewing agent can act on it.
"""
import re

from . import security_extra, security_web
from .common import (
    HTTP_ATTR_NAMES, STRING_NODES, TaintAnalyzer, call_arguments, collect_const_names,
    dynamic_parts, enclosing, enclosing_member_name, extract_attribute_names, invocation_name,
    is_string_building, iter_nodes, line_of, make_finding, node_text, short,
)

MODULE = "csharp-security"

RULE_SEVERITY = {
    "SQL_INJ": "high",
    "CMD_INJ": "high",
    "ENDPOINT_NO_AUTH": "low",
    "HARDCODED_SECRET": "high",
    "INSECURE_DESERIALIZATION": "high",
    "PATH_TRAVERSAL": "high",
    "WEAK_CRYPTO": "medium",
}
RULE_SEVERITY.update(security_web.RULE_SEVERITY)
RULE_SEVERITY.update(security_extra.RULE_SEVERITY)

AUTH_ATTR_NAMES = {"Authorize", "AuthorizeAttribute", "AllowAnonymous", "AllowAnonymousAttribute"}

# ------------------------------------------------------------------ HARDCODED_SECRET
SECRET_PATTERNS = [
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GitHub personal access token", re.compile(r"ghp_[0-9A-Za-z]{36}")),
    ("OpenAI-style secret key", re.compile(r"(?<![0-9A-Za-z_\-])sk-(?=[0-9A-Za-z]*[0-9])[0-9A-Za-z]{20,}")),
    ("PEM private key", re.compile(r"-----BEGIN (?![A-Z ]*(?:FAKE|EXAMPLE|DUMMY|TEST))[A-Z ]*PRIVATE KEY-----(?:\\n|\\r|\s)*[A-Za-z0-9+/=]{40,}")),
    ("connection string password", re.compile(
        r"(?:^|;)\s*(?:Password|Pwd)\s*=\s*(?!field\b|parameter\b|missing\b|required\b|empty\b)[^;\"'\s]{6,}",
        re.IGNORECASE)),
]

# ------------------------------------------------------------------ SQL_INJ
SQL_SINKS = {
    "fromsqlraw", "fromsqlrawinterpolated", "executesqlraw", "executesqlrawasync",
    "sqlcommand", "executereader", "executereaderasync", "executenonquery", "executenonqueryasync",
}
DAPPER_METHODS = (
    "Query", "QueryAsync", "QueryFirst", "QueryFirstAsync",
    "QueryFirstOrDefault", "QueryFirstOrDefaultAsync",
    "QuerySingle", "QuerySingleAsync",
    "QuerySingleOrDefault", "QuerySingleOrDefaultAsync",
    "Execute", "ExecuteAsync",
)
SINK_HINTS = (
    "fromsqlraw", "fromsqlrawinterpolated", "executesqlraw", "executesqlrawasync",
    "sqlcommand", "executereader", "executereaderasync", "executenonquery", "executenonqueryasync", "fromsql(",
    "dataadapter", "command(",
)
DAPPER_HINTS = tuple(m.lower() + "(" for m in DAPPER_METHODS)
SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH|MERGE|EXEC(?:UTE)?|ORDER\s+BY)\b",
    re.IGNORECASE,
)
GUID_OR_SCALAR_EXPR_RE = re.compile(
    r"^\s*\{?\s*[a-zA-Z0-9_.]*(?:id|tenantid|organizationid|orgid|runid|machineid|userid|count|limit|offset)\s*(?:\.tostring\(\))?\s*\}?\s*$",
    re.IGNORECASE,
)
SQL_EXEC_CALL_RE = re.compile(
    r"\b(?:FromSqlRaw|FromSqlRawInterpolated|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteScalar(?:Async)?|ExecuteReader(?:Async)?|ExecuteNonQuery(?:Async)?)\s*\(",
    re.IGNORECASE,
)
DAPPER_DYNAMIC_CALL_RE = re.compile(
    r"\.\s*(?:" + "|".join(DAPPER_METHODS) + r")\s*(?:<[^>]+>)?\s*\(\s*(\$[\"'][^;\n]+|[^,\)\n]+\+[^;\n]+)",
    re.IGNORECASE,
)
RAW_SQL_METHODS = {"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw", "FromSql"}
# ADO.NET command / adapter constructors take the SQL text first: new MySqlDataAdapter(sql, conn).
ADO_SQL_CTOR_RE = re.compile(r"(?:Sql|MySql|Npgsql|Sqlite|SQLite|OleDb|Odbc|Oracle)(?:Command|DataAdapter)")
# EF Core <= 2.x FromSql(string) runs the text raw; EF Core 7+ FromSql takes a FormattableString (parameterized).
CONCAT_DYNAMIC_RE = re.compile(r'\+\s*(?!\s*@?"|\s*\$"|\s*\')')
SQL_REASON = ("Attacker-influenced text is spliced into the SQL string itself, so quotes or keywords in the value "
              "change the query structure (read/modify/delete other rows). Use parameters "
              "(@p / SqlParameter / FromSqlInterpolated) instead.")

# ------------------------------------------------------------------ CMD_INJ
CMD_REASON_TAINTED = ("Request-controlled text becomes part of the executable or its command line; shell "
                      "metacharacters or extra switches let an attacker run arbitrary commands on the host.")
CMD_REASON_DYNAMIC = ("The command line is assembled by string building from non-constant values; if any part is "
                      "attacker-influenced it can inject extra arguments or commands. Prefer a fixed executable "
                      "with ProcessStartInfo.ArgumentList.Add(...) per argument.")

# ------------------------------------------------------------------ INSECURE_DESERIALIZATION
DANGEROUS_FORMATTERS = {
    "BinaryFormatter", "SoapFormatter", "NetDataContractSerializer", "LosFormatter", "ObjectStateFormatter",
}
UNSAFE_TYPENAME_RE = re.compile(r"\bTypeNameHandling\s*\.\s*(All|Objects|Arrays|Auto)\b")
TYPED_SERIALIZERS = {"DataContractJsonSerializer", "DataContractSerializer", "XmlSerializer"}
DESER_REASON = ("This deserializer instantiates types named inside the payload; a crafted payload can trigger "
                "gadget chains that execute code during deserialization (remote code execution).")

# ------------------------------------------------------------------ PATH_TRAVERSAL
FILE_SINK_CLASSES = {"File", "Directory"}
FILE_CTOR_SINKS = {"FileStream", "FileInfo", "DirectoryInfo", "StreamReader", "StreamWriter", "PhysicalFileResult"}
PATH_RESULT_METHODS = {"PhysicalFile", "SendFileAsync"}
TWO_PATH_FILE_METHODS = {"Copy", "Move", "Replace"}
STREAM_ARG_RE = re.compile(r"(?i)stream\b|stream$|\bbody\b|\.Body\b|Open\w*Stream\(|\bms\b|\bfs\b")
PATH_GUARD_PATTERNS = [
    re.compile(r'Contains\(\s*"\.\."'),
    re.compile(r"IndexOfAny\(\s*Path\.GetInvalid"),
    re.compile(r"Regex\.IsMatch|\.IsMatch\("),
    re.compile(r"StartsWith\("),
    re.compile(r"\b[A-Za-z_]*(?:Allowed|Allow|Whitelist|Allowlist|Valid)[A-Za-z_]*\s*\.\s*Contains\("),
    re.compile(r"IsPathRooted|IsValid[A-Za-z]*\("),
]
PATH_REASON = ("A request-controlled segment reaches a filesystem API without being reduced to a file name or "
               "checked against the base directory; '../' or an absolute path lets an attacker read/write files "
               "outside the intended folder. Use Path.GetFileName or GetFullPath + StartsWith(base).")

# ------------------------------------------------------------------ WEAK_CRYPTO
WEAK_HASH_RE = re.compile(r"^(?:MD5|SHA1|MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider|HMACMD5)$")
WEAK_CIPHER_RE = re.compile(r"^(?:DES|TripleDES|RC2|DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)$")
SECURITY_CONTEXT_RE = re.compile(
    r"passw|pwd|secret|token|credential|apikey|api_key|signature|signing|\bsign|auth|session|otp|nonce|salt|"
    r"encrypt|decrypt|cipher|hmac|login|verif",
    re.IGNORECASE,
)
NON_CRYPTO_CONTEXT_RE = re.compile(
    r"checksum|etag|fingerprint|cache|dedup|hashcode|contenthash|filehash|thumbprint|gravatar|bucket|shard|"
    r"partition|stable|deterministic|idempot",
    re.IGNORECASE,
)


# ====================================================================================
# Deterministic rules
# ====================================================================================

AUTH_LIKE_RE = re.compile(r"Authoriz|Authenticat|Permission|RequireRole|RequireScope|RequirePolicy|AllowAnonymous|"
                          r"ApiKey|RequireHttps.*Auth|Admin(?:Only|Area)?$|Scope$")
FRAMEWORK_BASES = {"Controller", "ControllerBase", "ApiController", "Microsoft.AspNetCore.Mvc.Controller",
                   "Microsoft.AspNetCore.Mvc.ControllerBase"}


def _has_auth_attr(node, src: bytes) -> bool:
    attrs = extract_attribute_names(node, src)
    return bool(attrs & AUTH_ATTR_NAMES) or any(AUTH_LIKE_RE.search(a) for a in attrs)


def _base_types(cls, src: bytes) -> list[str]:
    bl = next((c for c in cls.children if c.type == "base_list"), None)
    if bl is None:
        return []
    return [node_text(c, src).split("<")[0].strip() for c in bl.children if c.is_named]


def has_class_auth(method_node, source_bytes: bytes) -> bool:
    curr = method_node.parent
    while curr is not None:
        if curr.type == "class_declaration" and _has_auth_attr(curr, source_bytes):
            return True
        curr = curr.parent
    return False


def inherits_unknown_base(method_node, src: bytes) -> bool:
    """True if the controller derives from a project base class (its policy lives in another file)."""
    cls = enclosing(method_node, {"class_declaration"})
    if cls is None:
        return False
    bases = [b for b in _base_types(cls, src) if not (b.startswith("I") and b[1:2].isupper())]  # skip interfaces
    return any(b not in FRAMEWORK_BASES for b in bases)


def _declared_name_for_literal(node, src: bytes) -> str | None:
    decl = enclosing(node, {"variable_declarator", "assignment_expression", "property_declaration"})
    if decl is None:
        return None
    if decl.type == "assignment_expression":
        left = decl.child_by_field_name("left")
        return node_text(left, src) if left is not None else None
    name = decl.child_by_field_name("name")
    return node_text(name, src) if name is not None else None


def rule_endpoint_no_auth(node, src: bytes, out: list):
    method_attrs = extract_attribute_names(node, src)
    params = node.child_by_field_name("parameters")
    method_sig = node_text(params, src) if params is not None else ""
    is_http_endpoint = bool(method_attrs & HTTP_ATTR_NAMES) and (
        "HttpTrigger" in method_sig or not ("Function" in method_attrs or "FunctionAttribute" in method_attrs)
    )
    if not is_http_endpoint or _has_auth_attr(node, src) or has_class_auth(node, src):
        return
    if inherits_unknown_base(node, src):
        return  # intra-file scope: a custom base controller may declare the policy elsewhere
    name = node.child_by_field_name("name")
    verbs = sorted(method_attrs & HTTP_ATTR_NAMES)
    out.append(make_finding(
        "ENDPOINT_NO_AUTH", line_of(node),
        source=f"HTTP endpoint '{node_text(name, src) if name else '?'}' ([{verbs[0]}])",
        guard="missing [Authorize] / [AllowAnonymous] on method and class",
        sink="HTTP endpoint",
        reason=("The endpoint's access policy is not declared, so it is reachable by whatever the global default "
                "is (often anonymous). Declare [Authorize] (or an explicit [AllowAnonymous] if public by design)."),
    ))


def rule_hardcoded_secret(node, src: bytes, out: list):
    lit = node_text(node, src)
    for kind, pat in SECRET_PATTERNS:
        if pat.search(lit):
            name = _declared_name_for_literal(node, src)
            out.append(make_finding(
                "HARDCODED_SECRET", line_of(node),
                source=f"string literal{f' assigned to {name!r}' if name else ''} ({kind}, value redacted)",
                guard="secret embedded in source instead of configuration / secret store",
                sink="source code / build artifacts",
                reason=("Anyone with read access to the repository, a build artifact or a decompiled binary obtains "
                        "this credential; it cannot be rotated without a code change. Load it from Key Vault / "
                        "user-secrets / environment configuration."),
            ))
            return


def rule_cmd_injection(node, src: bytes, ctx: dict, out: list):
    """Process.Start(...), new ProcessStartInfo(...), and FileName/Arguments assignments."""
    taint: TaintAnalyzer = ctx["taint"]
    consts = ctx["consts"]
    candidates = []  # (expr, role)
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        if name == "Start" and recv.split(".")[-1] == "Process":
            args = call_arguments(node)
            for i, a in enumerate(args[:2]):
                candidates.append((a, "executable" if i == 0 else "arguments"))
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is not None and node_text(ctype, src).split(".")[-1] == "ProcessStartInfo":
            args = call_arguments(node)
            for i, a in enumerate(args[:2]):
                candidates.append((a, "executable" if i == 0 else "arguments"))
            init = node.child_by_field_name("initializer")
            if init is not None:
                for asg in init.children:
                    if asg.type == "assignment_expression":
                        left = asg.child_by_field_name("left")
                        lname = node_text(left, src) if left is not None else ""
                        if lname in {"FileName", "Arguments"}:
                            candidates.append((asg.child_by_field_name("right"), "executable" if lname == "FileName" else "arguments"))
    elif node.type == "assignment_expression" and ctx["has_psi"]:
        left = node.child_by_field_name("left")
        if left is not None and left.type == "member_access_expression":
            lname = node_text(left.child_by_field_name("name"), src)
            recv = node_text(left.child_by_field_name("expression"), src).lower()
            if lname in {"FileName", "Arguments"} and ("psi" in recv or "startinfo" in recv or "processinfo" in recv):
                candidates.append((node.child_by_field_name("right"), "executable" if lname == "FileName" else "arguments"))

    for expr, role in candidates:
        if expr is None or expr.type in STRING_NODES:
            continue
        # Process.Start(psi) with a ProcessStartInfo variable: the psi construction is analyzed instead.
        if node.type == "invocation_expression" and role == "executable" and expr.type == "identifier":
            ptxt = node_text(expr, src).lower()
            if "psi" in ptxt or "startinfo" in ptxt or "info" in ptxt:
                continue
        scope = taint.scope_of(node)
        origin = taint.expr_taint(expr, taint.tainted(scope))
        sink = f"process execution ({role}: {short(node_text(expr, src), 80)})"
        if origin:
            out.append(make_finding(
                "CMD_INJ", line_of(expr), severity="high",
                source=origin, guard="no allowlist / argument escaping before process start",
                sink=sink, reason=CMD_REASON_TAINTED))
        elif is_string_building(expr, consts, src):
            safe = taint.typed_safe_names(scope) if scope is not None else set()
            parts = [x for x in dynamic_parts(expr, consts, src)
                     if re.sub(r"\.ToString\(\)$", "", x.strip()) not in safe]
            if not parts:
                continue
            out.append(make_finding(
                "CMD_INJ", line_of(expr), severity="low", confidence=0.6,
                source=", ".join(short(p, 40) for p in parts[:4]),
                guard="command line built by interpolation/concatenation instead of ArgumentList",
                sink=sink, reason=CMD_REASON_DYNAMIC))


def _serialize_only(node, src: bytes) -> bool:
    """`new BinaryFormatter()` used only to write: `(new BinaryFormatter()).Serialize(ms, v)` or a local formatter in
    a method that never calls Deserialize. Writing a payload instantiates no attacker-chosen types; a formatter
    stored in a field or returned is still reported (its use is elsewhere)."""
    p = node.parent
    while p is not None and p.type == "parenthesized_expression":
        p = p.parent
    if p is not None and p.type == "member_access_expression":
        member = p.child_by_field_name("name")
        return member is not None and node_text(member, src) == "Serialize"
    method = enclosing(node, {"method_declaration", "local_function_statement", "constructor_declaration",
                              "lambda_expression"})
    if method is None or "Deserialize" in node_text(method, src):
        return False
    decl = p.parent if p is not None and p.type == "equals_value_clause" else p
    if decl is None or decl.type != "variable_declarator":
        return False
    name_node = decl.child_by_field_name("name") or next((c for c in decl.children if c.type == "identifier"), None)
    if name_node is None:
        return False
    var = node_text(name_node, src)
    body = node_text(method, src)
    return re.search(rf"\b{re.escape(var)}\s*\.\s*Serialize\s*\(", body) is not None and \
        re.search(rf"\breturn\s+{re.escape(var)}\b|=\s*{re.escape(var)}\s*;", body) is None


def rule_insecure_deserialization(node, src: bytes, ctx: dict, out: list):
    if node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1].split("<")[0] if ctype is not None else ""
        if tname in DANGEROUS_FORMATTERS and not _serialize_only(node, src):
            out.append(make_finding(
                "INSECURE_DESERIALIZATION", line_of(node),
                source=f"'{tname}' instance (payload origin not locally bounded)",
                guard=f"{tname} is unsafe for any data that is not fully trusted; no SerializationBinder can fix it",
                sink="type-instantiating deserializer", reason=DESER_REASON))
        elif tname == "JavaScriptSerializer":
            args_txt = node_text(node, src)
            if "TypeResolver" in args_txt:
                out.append(make_finding(
                    "INSECURE_DESERIALIZATION", line_of(node),
                    source="JavaScriptSerializer with a type resolver",
                    guard="type resolver lets the payload choose the CLR type (__type)",
                    sink="type-instantiating deserializer", reason=DESER_REASON))
        elif tname in TYPED_SERIALIZERS:
            args = call_arguments(node)
            if args and re.search(r"\bType\.GetType\(|Activator\.|Assembly\.", node_text(args[0], src)):
                out.append(make_finding(
                    "INSECURE_DESERIALIZATION", line_of(node),
                    source=f"runtime-resolved type passed to {tname}: {short(node_text(args[0], src), 60)}",
                    guard="target type is not a fixed compile-time type",
                    sink="type-instantiating deserializer", reason=DESER_REASON))
    elif node.type == "member_access_expression":
        m = UNSAFE_TYPENAME_RE.fullmatch(node_text(node, src).replace(" ", ""))
        if m:
            out.append(make_finding(
                "INSECURE_DESERIALIZATION", line_of(node),
                source=f"Newtonsoft.Json setting TypeNameHandling.{m.group(1)}",
                guard="TypeNameHandling != None (no restrictive SerializationBinder verified locally)",
                sink="JsonConvert / JsonSerializer deserialization", reason=DESER_REASON))


def _path_sink_args(node, src: bytes):
    """Return (sink_label, [path argument exprs]) or None."""
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        cls = recv.split(".")[-1]
        args = call_arguments(node)
        if cls in FILE_SINK_CLASSES and args and name not in {"GetCurrentDirectory"}:
            n = 2 if (cls == "File" and name in TWO_PATH_FILE_METHODS) or (cls == "Directory" and name == "Move") else 1
            return f"{cls}.{name}", args[:n]
        if name in PATH_RESULT_METHODS and args:
            return name, args[:1]
        if cls == "Results" and name == "File" and args and args[0].type not in {"identifier"} | STRING_NODES:
            return "Results.File", args[:1]
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        args = call_arguments(node)
        if tname in FILE_CTOR_SINKS and args:
            if tname in {"StreamReader", "StreamWriter"} and STREAM_ARG_RE.search(node_text(args[0], src)):
                return None  # reader/writer over an existing Stream (request body, upload), not a file path
            return f"new {tname}", args[:1]
    return None


def rule_path_traversal(node, src: bytes, ctx: dict, out: list):
    hit = _path_sink_args(node, src)
    if hit is None:
        return
    sink_label, args = hit
    taint: TaintAnalyzer = ctx["taint"]
    scope = taint.scope_of(node)
    if scope is None:
        return
    tainted = taint.tainted(scope)
    if not tainted and "Request" not in node_text(node, src):
        return
    body_txt = node_text(scope, src)
    if "GetFullPath" in body_txt and "StartsWith" in body_txt:
        return
    guarded = taint.guarded_names(scope, PATH_GUARD_PATTERNS)
    effective = {k: v for k, v in tainted.items() if k not in guarded}
    for a in args:
        origin = taint.expr_taint(a, effective)
        if origin:
            out.append(make_finding(
                "PATH_TRAVERSAL", line_of(node),
                source=origin,
                guard="no Path.GetFileName / GetFullPath+StartsWith(base) / allowlist check on the path segment",
                sink=f"filesystem access ({sink_label})", reason=PATH_REASON))
            return


def rule_weak_crypto(node, src: bytes, ctx: dict, out: list):
    tname = None
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        cls = recv.split(".")[-1]
        if name in {"Create", "HashData", "HashDataAsync", "ComputeHash"} and (WEAK_HASH_RE.match(cls) or WEAK_CIPHER_RE.match(cls)):
            tname = cls
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        t = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        if WEAK_HASH_RE.match(t) or WEAK_CIPHER_RE.match(t):
            tname = t
    if not tname:
        return
    is_cipher = bool(WEAK_CIPHER_RE.match(tname))
    stmt = enclosing(node, {"local_declaration_statement", "expression_statement", "return_statement",
                            "field_declaration", "arrow_expression_clause"})
    context = " ".join(filter(None, [
        enclosing_member_name(node, src),
        _enclosing_class_name(node, src),
        node_text(stmt, src) if stmt is not None else "",
    ]))
    context = re.sub(r"(?i)cancellation_?token|\bct\b", "", context)
    if _pragma_disabled(node, src, ("CA5350", "CA5351")):
        return  # the author already acknowledged this weak-crypto use for the analyzer
    if not is_cipher:
        if NON_CRYPTO_CONTEXT_RE.search(context) or not SECURITY_CONTEXT_RE.search(context):
            return
    out.append(make_finding(
        "WEAK_CRYPTO", line_of(node), severity="medium",
        source=f"{tname} used in '{short(enclosing_member_name(node, src) or 'member', 40)}'",
        guard=("broken cipher (use AES-GCM)" if is_cipher
               else "collision-prone hash in a security context (use SHA-256+, HMAC-SHA256, or PBKDF2/Argon2 for passwords)"),
        sink="cryptographic protection of credentials / tokens / signatures",
        reason=("MD5/SHA-1 collisions and fast brute force make hashes forgeable or reversible; DES/RC2/3DES keys "
                "are brute-forceable. Data 'protected' this way can be forged or recovered."),
    ))


def _pragma_disabled(node, src: bytes, codes: tuple[str, ...]) -> bool:
    """True if `#pragma warning disable <code>` is active at node's line (simple textual scan of the file)."""
    lines = src.decode("utf-8", errors="ignore").splitlines()[: node.start_point[0]]
    active = False
    for line in lines:
        t = line.strip()
        if t.startswith("#pragma warning") and any(c in t for c in codes):
            active = " disable " in f" {t} "
    return active


def _enclosing_class_name(node, src: bytes) -> str:
    c = enclosing(node, {"class_declaration", "record_declaration", "struct_declaration"})
    if c is None:
        return ""
    name = c.child_by_field_name("name")
    return node_text(name, src) if name is not None else ""


def run_deterministic_rules(root, src: bytes) -> list[dict]:
    findings: list[dict] = []
    code_txt = src.decode("utf-8", errors="ignore")
    ctx = {
        "taint": TaintAnalyzer(root, src),
        "consts": collect_const_names(root, src),
        "has_psi": "ProcessStartInfo" in code_txt or ".StartInfo" in code_txt,
    }
    check_cmd = "Process" in code_txt
    check_deser = any(k in code_txt for k in ("Formatter", "Serializer", "TypeNameHandling"))
    check_path = any(k in code_txt for k in ("File", "Directory", "Stream"))
    check_crypto = any(k in code_txt for k in ("MD5", "SHA1", "DES", "RC2"))
    web_hints = security_web.hints_for(code_txt)
    extra_hints = security_extra.hints_for(code_txt)

    for node in iter_nodes(root):
        t = node.type
        if t == "method_declaration":
            rule_endpoint_no_auth(node, src, findings)
        elif t in STRING_NODES or t == "interpolated_string_expression":
            rule_hardcoded_secret(node, src, findings)
        if t in {"invocation_expression", "object_creation_expression", "assignment_expression"}:
            if check_cmd:
                rule_cmd_injection(node, src, ctx, findings)
        if t in {"invocation_expression", "object_creation_expression"}:
            if check_path:
                rule_path_traversal(node, src, ctx, findings)
            if check_crypto:
                rule_weak_crypto(node, src, ctx, findings)
        if check_deser and t in {"object_creation_expression", "member_access_expression"}:
            rule_insecure_deserialization(node, src, ctx, findings)
        security_web.run(node, src, ctx, findings, web_hints)
        security_extra.run(node, src, ctx, findings, extra_hints)
    return findings


# ====================================================================================
# SQL_INJ
# ====================================================================================

def _is_safe_guid_set_sql(sql_text: str) -> bool:
    statements = [s.strip() for s in sql_text.strip().split(";") if s.strip()]
    if not statements:
        return False
    has_interp_stmt = False
    for stmt in statements:
        if re.match(r"^\s*SET\s+[a-zA-Z0-9_.]+\s*=\s*['\"]?(?:\{[^}]+\}|true|false|\d+)['\"]?\s*$", stmt, re.IGNORECASE):
            exprs = re.findall(r"\{([^{}]+)\}", stmt)
            if exprs:
                has_interp_stmt = True
                if not all(GUID_OR_SCALAR_EXPR_RE.match(e) for e in exprs):
                    return False
        else:
            return False
    return has_interp_stmt


def _interp_names(text: str) -> list[str]:
    return [e.strip() for e in re.findall(r"\{([^{}:]+)(?::[^{}]*)?\}", text)]


def _concat_names(text: str) -> list[str]:
    return [m for m in re.findall(r"\+\s*([A-Za-z_][A-Za-z0-9_.]*(?:\(\))?)", text) if not m.endswith("Sql")]


SAFE_SQL_PART_RE = re.compile(
    r"(?i)^_?\w*(?:config|options|settings)\w*\.\w*(?:schema|table)\w*$|quoted|escaped|sanitized|bracketed")


def _all_parts_safe(parts: list[str]) -> bool:
    real = [p for p in parts if p and not p.startswith("(via")]
    return bool(real) and all(SAFE_SQL_PART_RE.search(p.strip()) for p in real)


def _sql_detail(source: list[str], guard: str) -> dict:
    uniq = list(dict.fromkeys(s for s in source if s))
    return {"source": ", ".join(uniq[:5]) or None, "guard": guard, "_parts": uniq}


class _SqlFlowTracer:
    """Follows SQL text through same-file helpers: params (via call sites), locals and helper return values."""

    MAX_DEPTH = 4

    def __init__(self, root, src: bytes, consts: set[str]):
        self.src, self.consts = src, consts
        self.ta = TaintAnalyzer(root, src)
        self.callers: dict[int, list] = {}
        for n in iter_nodes(root):
            if n.type == "invocation_expression":
                for m in self.ta._local_callees(n):
                    self.callers.setdefault(m.id, []).append(n)

    def _dynamic(self, expr):
        """Parts list if expr builds SQL text from non-constant values."""
        txt = node_text(expr, self.src)
        if not SQL_KEYWORD_RE.search(txt):
            return None
        if expr.type == "interpolated_string_expression":
            body = txt.lstrip("$@").strip('"')
            if _is_safe_guid_set_sql(body):
                return None
        if is_string_building(expr, self.consts, self.src):
            parts = [x for x in dynamic_parts(expr, self.consts, self.src) if not re.search(r"Sql$", x.strip())]
            if parts and not _all_parts_safe(parts):
                return parts
        return None

    def _method_of(self, node):
        return enclosing(node, {"method_declaration", "local_function_statement"})

    def resolve(self, expr, depth: int):
        if expr is None or depth > self.MAX_DEPTH:
            return None
        parts = self._dynamic(expr)
        if parts:
            m = self._method_of(expr)
            name = m.child_by_field_name("name") if m is not None else None
            return parts, f"{node_text(name, self.src) if name is not None else '?'}() line {line_of(expr)}"
        if expr.type == "parenthesized_expression":
            inner = [c for c in expr.children if c.is_named]
            return self.resolve(inner[0], depth) if inner else None
        if expr.type == "identifier":
            ident = node_text(expr, self.src)
            method = self._method_of(expr)
            if method is None:
                return None
            for d in iter_nodes(method):  # local declared in the same method
                if d.type == "variable_declarator":
                    dn = d.child_by_field_name("name")
                    if dn is not None and node_text(dn, self.src) == ident and d.start_byte < expr.start_byte:
                        vals = [c for c in d.children if c.is_named and c.id != dn.id]
                        if vals:
                            return self.resolve(vals[-1], depth + 1)
            for i, prm in enumerate(self.ta._params(method)):  # parameter fed by same-file callers
                pn = prm.child_by_field_name("name")
                if pn is not None and node_text(pn, self.src) == ident:
                    for call in self.callers.get(method.id, []):
                        args = call_arguments(call)
                        if i < len(args):
                            hit = self.resolve(args[i], depth + 1)
                            if hit:
                                return hit
            return None
        if expr.type == "invocation_expression":
            for m in self.ta._local_callees(expr):
                body = m.child_by_field_name("body") or next(
                    (c for c in m.children if c.type == "arrow_expression_clause"), None)
                if body is None:
                    continue
                rets = [body] if body.type == "arrow_expression_clause" else [
                    r for r in iter_nodes(body) if r.type == "return_statement"]
                for r in rets:
                    vals = [c for c in r.children if c.is_named]
                    hit = self.resolve(vals[-1], depth + 1) if vals else None
                    if hit:
                        return hit
        return None


def _literal_return_helpers(root, src: bytes) -> set[str]:
    """Names of same-file methods whose every return value is a string literal (e.g. a switch over an enum that
    returns fixed SQL fragments). Overloads must all qualify."""
    good: dict[str, bool] = {}
    for m in iter_nodes(root):
        if m.type not in {"method_declaration", "local_function_statement"}:
            continue
        name_node = m.child_by_field_name("name")
        body = m.child_by_field_name("body")
        if name_node is None:
            continue
        name = node_text(name_node, src)
        ok = False
        if body is not None:
            rets = [r for r in iter_nodes(body) if r.type == "return_statement"]
            vals = [next((c for c in r.children if c.is_named), None) for r in rets]
            ok = bool(vals) and all(v is not None and v.type in STRING_NODES and v.type != "interpolated_string_expression"
                                    for v in vals)
        good[name] = good.get(name, True) and ok
    return {n for n, ok in good.items() if ok}


def find_dynamic_sql_lines(code: str, include_dapper: bool = False, root=None, src: bytes | None = None) -> dict[int, dict]:
    """Line -> {source, guard} for SQL sinks receiving dynamically built text."""
    lines_list = code.splitlines()
    hits: dict[int, dict] = {}
    literal_helpers = _literal_return_helpers(root, src) if root is not None and src is not None else set()

    def add(line: int, detail: dict):
        parts = detail.get("_parts")
        if parts is not None and literal_helpers:
            real = [p for p in parts if p and not p.startswith("(")]
            # only a part that is exactly one helper call (no member access / operators after it)
            if real and all((m := re.fullmatch(r"(\w+)\s*\([^()]*\)", p.strip())) and m.group(1) in literal_helpers
                            for p in real):
                return  # every dynamic part is a same-file helper that only returns string literals
        if detail.get("_parts") is not None and _all_parts_safe(detail.pop("_parts")):
            return
        detail.pop("_parts", None)
        hits.setdefault(line, detail)

    for m in re.finditer(
        r'(?:FromSqlRaw|FromSqlRawInterpolated|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlCommand)\s*\(\s*\$"([^"]+)"',
        code, re.IGNORECASE | re.DOTALL,
    ):
        if not _is_safe_guid_set_sql(m.group(1)):
            add(code[:m.start()].count("\n") + 1,
                _sql_detail(_interp_names(m.group(1)), "unparameterized string interpolation ($\"...\") in raw SQL"))

    if root is not None and src is not None:
        consts = collect_const_names(root, src)
        tracer = None
        for n in iter_nodes(root):
            expr, anchor = None, None
            if n.type == "invocation_expression":
                _, name = invocation_name(n, src)
                if name in RAW_SQL_METHODS:
                    args = call_arguments(n)
                    expr = args[0] if args else None
                    # FromSql($"...") binds the interpolation holes as parameters (FormattableString overload);
                    # decided per call, not by searching the file for "FormattableString"
                    if name == "FromSql" and expr is not None and expr.type == "interpolated_string_expression":
                        expr = None
                    fn = n.child_by_field_name("function")
                    anchor = (fn.child_by_field_name("name") if fn is not None and fn.type == "member_access_expression" else None) or n
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and node_text(left, src).split(".")[-1] == "CommandText":
                    expr, anchor = n.child_by_field_name("right"), n
            elif n.type == "object_creation_expression":
                ctype = n.child_by_field_name("type")
                if ctype is not None and ADO_SQL_CTOR_RE.fullmatch(node_text(ctype, src).split(".")[-1]):
                    args = call_arguments(n)
                    expr, anchor = (args[0] if args else None), n
            if expr is None or expr.type == "interpolated_string_expression":
                continue  # interpolation is handled above (with the safe SET exemption)
            if expr.type == "binary_expression" and is_string_building(expr, consts, src):
                parts = [x for x in dynamic_parts(expr, consts, src) if not re.search(r"Sql$", x.strip())]
                if parts:
                    add(line_of(anchor), _sql_detail(parts, "string concatenation (+) into SQL text instead of parameters"))
            elif expr.type in {"identifier", "invocation_expression"}:
                # SQL text that arrives through a same-file helper: a parameter fed by callers, a local, or the
                # return value of a helper that builds it.
                tracer = tracer or _SqlFlowTracer(root, src, consts)
                hit = tracer.resolve(expr, 0)
                if hit:
                    parts, where = hit
                    add(line_of(anchor), _sql_detail(parts + [f"(built in {where})"],
                                                     "dynamic SQL text built in a helper and executed raw"))

    var_to_line: dict[str, tuple[int, list[str]]] = {}
    for m in re.finditer(r'(?:var|string)\s+([a-zA-Z0-9_]+)\s*=\s*\$"([^"]+)"', code, re.DOTALL):
        var_name, body = m.group(1), m.group(2)
        if SQL_KEYWORD_RE.search(body) and not _is_safe_guid_set_sql(body):
            var_to_line[var_name] = (code[:m.start()].count("\n") + 1, _interp_names(body))

    sb_vars: set[str] = set()
    for m in re.finditer(r'(?:var|StringBuilder)\s+([a-zA-Z0-9_]+)\s*=\s*new\s+StringBuilder', code):
        sb_vars.add(m.group(1))

    dynamic_sb_vars: dict[str, list[str]] = {}
    for m in re.finditer(r'\b([a-zA-Z0-9_]+)\.Append(?:Line)?\s*\(\s*(?:\$"([^"]+)"|([^;\n]+))', code, re.DOTALL):
        sb_name, interp_part, raw_part = m.group(1), m.group(2), m.group(3) or ""
        if sb_name in sb_vars:
            if interp_part and SQL_KEYWORD_RE.search(interp_part) and not _is_safe_guid_set_sql(interp_part):
                dynamic_sb_vars.setdefault(sb_name, []).extend(_interp_names(interp_part))
            elif interp_part and _interp_names(interp_part) and sb_name in dynamic_sb_vars:
                dynamic_sb_vars[sb_name].extend(_interp_names(interp_part))
            if "+" in raw_part and CONCAT_DYNAMIC_RE.search(raw_part):
                dynamic_sb_vars.setdefault(sb_name, []).extend(_concat_names(raw_part))

    for idx, raw_line in enumerate(lines_list, start=1):
        if SQL_EXEC_CALL_RE.search(raw_line):
            for var_name, (decl_line, parts) in var_to_line.items():
                if re.search(rf"\b{re.escape(var_name)}\b", raw_line):
                    add(idx, _sql_detail(parts + [f"(via '{var_name}', line {decl_line})"],
                                         "interpolated SQL stored in a local and executed raw"))
            for sb_name, parts in dynamic_sb_vars.items():
                if re.search(rf"\b{re.escape(sb_name)}\b", raw_line):
                    add(idx, _sql_detail(parts + [f"(via StringBuilder '{sb_name}')"],
                                         "SQL assembled with StringBuilder from dynamic fragments"))

    if include_dapper:
        for m in DAPPER_DYNAMIC_CALL_RE.finditer(code):
            arg_expr = m.group(1).strip()
            line = code[:m.start()].count("\n") + 1
            if arg_expr.startswith('$"') and not _is_safe_guid_set_sql(arg_expr[2:]):
                add(line, _sql_detail(_interp_names(arg_expr), "interpolated SQL passed to Dapper without parameters"))
            elif "+" in arg_expr and CONCAT_DYNAMIC_RE.search(arg_expr):
                add(line, _sql_detail(_concat_names(arg_expr), "concatenated SQL passed to Dapper without parameters"))

        for m in re.finditer(
            r"\.\s*(?:" + "|".join(DAPPER_METHODS) + r")\s*(?:<[^>]+>)?\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\b",
            code, re.IGNORECASE,
        ):
            ident = m.group(1)
            line = code[:m.start()].count("\n") + 1
            if ident in var_to_line:
                decl_line, parts = var_to_line[ident]
                add(line, _sql_detail(parts + [f"(via '{ident}', line {decl_line})"],
                                      "interpolated SQL stored in a local and passed to Dapper"))
            elif ident in dynamic_sb_vars:
                add(line, _sql_detail(dynamic_sb_vars[ident] + [f"(via StringBuilder '{ident}')"],
                                      "StringBuilder SQL passed to Dapper"))
    return hits


def blank_comments(root, src: bytes) -> str:
    """Source text with comments replaced by spaces (newlines kept) so regex layers ignore commented code."""
    buf = bytearray(src)
    for n in iter_nodes(root):
        if n.type == "comment":
            for i in range(n.start_byte, n.end_byte):
                if buf[i] not in (10, 13):
                    buf[i] = 32
    return buf.decode("utf-8", errors="ignore")


def run_sql_taint(code: str, include_dapper: bool = False, regex_code: str | None = None,
                  root=None, src: bytes | None = None) -> list[dict]:
    """Deterministic dynamic-SQL detection (interpolation, concatenation, StringBuilder, locals)."""
    low_code = code.lower()
    if not any(h in low_code for h in SINK_HINTS) and not (include_dapper and any(h in low_code for h in DAPPER_HINTS)):
        return []
    sql_hits = find_dynamic_sql_lines(regex_code or code, include_dapper=include_dapper, root=root, src=src)
    return [
        make_finding("SQL_INJ", ln, confidence=0.9, source=d["source"], guard=d["guard"],
                     sink="SQL command execution", reason=SQL_REASON)
        for ln, d in sql_hits.items()
    ]


def analyze(root, src: bytes, code: str, *, include_dapper: bool = False, **_) -> list[dict]:
    findings = run_deterministic_rules(root, src)
    findings.extend(run_sql_taint(code, include_dapper=include_dapper, regex_code=blank_comments(root, src),
                                  root=root, src=src))
    for f in findings:
        f.setdefault("severity", RULE_SEVERITY.get(f["rule"], "medium"))
        f["module"] = MODULE
    return findings
