"""Shared tree-sitter helpers, finding schema and intra-procedural taint engine for C# modules.

Scope is strictly single-file / intra-procedural: taint starts at locally identifiable
request inputs (endpoint parameters, Request.* accessors) and propagates through local
assignments inside one method / lambda. No cross-file or inter-procedural tracking.
"""
import re
from pathlib import Path

import tree_sitter_c_sharp as tscsharp
from tree_sitter import Language, Parser

from ...core import SEVERITY_RANK, make_finding, short  # noqa: F401  (shared finding schema)

CS_LANGUAGE = Language(tscsharp.language())
cs_parser = Parser(CS_LANGUAGE)


FUNCTION_LIKE = {
    "method_declaration", "constructor_declaration", "local_function_statement",
    "lambda_expression", "anonymous_method_expression", "accessor_declaration",
    "operator_declaration", "conversion_operator_declaration",
}
STRING_NODES = {"string_literal", "verbatim_string_literal", "raw_string_literal", "character_literal"}
LITERAL_NODES = STRING_NODES | {
    "integer_literal", "real_literal", "boolean_literal", "null_literal",
}

HTTP_ATTR_NAMES = {
    "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead", "HttpOptions",
    "HttpGetAttribute", "HttpPostAttribute", "HttpPutAttribute", "HttpDeleteAttribute",
    "HttpPatchAttribute", "HttpHeadAttribute", "HttpOptionsAttribute",
    "Function", "FunctionAttribute",
}
FROM_ATTR_NAMES = {
    "FromQuery", "FromRoute", "FromBody", "FromForm", "FromHeader",
    "FromQueryAttribute", "FromRouteAttribute", "FromBodyAttribute", "FromFormAttribute", "FromHeaderAttribute",
}
MAP_METHODS = {"MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapMethods", "Map"}
# Parameter types that can carry attacker-controlled text.
TEXT_TYPE_RE = re.compile(r"^(?:string\??|string\[\]\??|IFormFile\??|StringValues\??|IEnumerable<string>\??|List<string>\??)$")
# ASP.NET Core (Query, Form, Headers, RouteValues, Cookies, Body, Path) and classic System.Web (QueryString, Params,
# ServerVariables, RawUrl, PathInfo, Files, InputStream, Unvalidated, and the `Request["x"]` indexer).
REQUEST_SOURCE_RE = re.compile(
    r"\b(?:Request|HttpContext\.Request|req)\s*\.\s*(?:Query|Form|Headers|RouteValues|Cookies|Body|Path|QueryString|"
    r"Params|ServerVariables|RawUrl|PathInfo|Files|InputStream|Unvalidated|ContentType|UserAgent)\b"
    r"|\bRequest\s*\[\s*\""
)
# WebForms controls whose .Text / .Value comes from the posted form
WEBFORMS_INPUT_TYPES = {"TextBox", "HtmlInputText", "HtmlTextArea", "HtmlInputHidden", "HiddenField", "HtmlInputPassword"}
# ServerVariables keys that the web server fixes itself or that are IP/number/enum shaped.
# Client-derived ones (SERVER_NAME, REMOTE_HOST, AUTH_USER, LOGON_USER, HTTP_*, ...) are NOT here.
_SV_KEYS = (r"REMOTE_ADDR|LOCAL_ADDR|SERVER_PORT|SERVER_PORT_SECURE|HTTPS|REQUEST_METHOD|INSTANCE_ID|"
            r"GATEWAY_INTERFACE|SERVER_PROTOCOL")
SERVER_VAR_SAFE_RE = re.compile(
    r"\A\s*(?:[\w.]*\.)?ServerVariables\s*(?:\[\s*\"(?:" + _SV_KEYS + r")\"\s*\]|"
    r"\.Get\(\s*\"(?:" + _SV_KEYS + r")\"\s*\))\s*\Z"
)
# Member accesses that turn a tainted string into a non-injectable value.
NON_PROPAGATING_MEMBERS = {"Length", "Count", "IsEmpty", "HasValue", "Any", "GetHashCode"}
NUMERIC_SANITIZERS = {
    "Parse", "TryParse", "ToInt32", "ToInt64", "ToBoolean", "ToDecimal", "ToDouble",
    "IsNullOrEmpty", "IsNullOrWhiteSpace", "Equals", "Contains", "StartsWith", "EndsWith",
    "IsMatch", "Exists", "Compare",
}
COMPARISON_OPS = {"==", "!=", "<", ">", "<=", ">=", "&&", "||"}
STRING_PASSTHROUGH = {"ToString", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToLowerInvariant", "ToUpper",
                      "ToUpperInvariant", "Replace", "Substring", "First", "FirstOrDefault", "Single", "SingleOrDefault"}
READER_GETTERS = {"GetString", "GetValue", "GetFieldValue", "GetSqlString", "GetSqlValue", "GetFieldValueAsync"}
DB_READER_RE = re.compile(r"DataReader\b|\bExecuteReader\w*\(|\bExecuteReaderAsync\(")
BUILDER_APPENDS = {"Append", "AppendLine", "AppendFormat", "AppendJoin", "Insert"}
STRING_BUILDERS = {"Format", "Concat", "Join", "Combine", "GetFullPath", "Append", "AppendLine", "AppendFormat",
                   "Insert", "Replace", "UrlDecode", "UnescapeDataString", "GetString", "FromBase64String", "Trim",
                   "ToString", "ChangeExtension", "Create"}
SANITIZER_NAME_RE = re.compile(r"(?i)^(?:sanitiz|validat|ensure|clean|safe|escape|encode|normaliz|whitelist|allowlist)")
ENCODERS = {"HtmlEncode", "HtmlAttributeEncode", "JavaScriptStringEncode", "UrlEncode", "EscapeDataString",
            "EscapeUriString", "Encode", "Sanitize"}
SAFE_TYPE_NAMES = {"int", "long", "short", "byte", "uint", "ulong", "double", "float", "decimal", "bool", "Guid",
                   "Int32", "Int64", "Boolean", "Decimal", "Double", "DateTime", "DateTimeOffset", "TimeSpan"}
SAFE_TYPE_RE = re.compile(r"^(?:" + "|".join(sorted(SAFE_TYPE_NAMES)) + r")\??$")


def node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def line_of(node) -> int:
    return node.start_point[0] + 1


def iter_nodes(root, skip_types: frozenset | set = frozenset()):
    """Pre-order DFS in source order. Does not descend into nodes whose type is in skip_types (root excluded)."""
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        if n is not root and n.type in skip_types:
            continue
        stack.extend(reversed(n.children))


def has_descendant_type(node, target_type: str) -> bool:
    return any(n.type == target_type for n in iter_nodes(node) if n is not node)


def is_test_file(path: Path) -> bool:
    lower_parts = {p.lower() for p in path.parts}
    if lower_parts & {"tests", "test", "spec", "specs"}:
        return True
    if any(p.endswith((".tests", ".test", ".smoketests", ".integrationtests")) for p in lower_parts):
        return True
    name = path.name.lower()
    return name.endswith(("tests.cs", "test.cs", "spec.cs"))


def extract_attribute_names(node, source_bytes: bytes) -> set[str]:
    names = set()
    for child in node.children:
        if child.type == "attribute_list":
            for attr in child.children:
                if attr.type == "attribute":
                    name_node = attr.child_by_field_name("name") or (attr.children[0] if attr.children else None)
                    if name_node:
                        txt = node_text(name_node, source_bytes).split(".")[-1].split("(")[0].strip()
                        if txt:
                            names.add(txt)
    return names


def invocation_name(inv, source_bytes: bytes) -> tuple[str, str]:
    """Return (receiver_text, method_name) for an invocation_expression."""
    fn = inv.child_by_field_name("function")
    if fn is None:
        return "", ""
    if fn.type == "member_access_expression":
        recv = fn.child_by_field_name("expression")
        name = fn.child_by_field_name("name")
        name_txt = node_text(name, source_bytes) if name else ""
        name_txt = name_txt.split("<")[0]
        return (node_text(recv, source_bytes) if recv else ""), name_txt
    if fn.type == "generic_name":
        return "", node_text(fn, source_bytes).split("<")[0]
    return "", node_text(fn, source_bytes)


def call_arguments(call) -> list:
    args = call.child_by_field_name("arguments")
    if args is None:
        return []
    out = []
    for a in args.children:
        if a.type == "argument":
            named = any(c.type == "name_colon" for c in a.children)
            expr = [c for c in a.children if c.is_named and c.type != "name_colon"]
            if expr and not named:
                out.append(expr[-1])
            elif expr and named:
                out.append(expr[-1])
    return out


def enclosing(node, types: set[str]):
    curr = node.parent
    while curr is not None:
        if curr.type in types:
            return curr
        curr = curr.parent
    return None


def enclosing_member_name(node, source_bytes: bytes) -> str:
    m = enclosing(node, {"method_declaration", "constructor_declaration", "local_function_statement", "property_declaration"})
    if m is None:
        return ""
    name = m.child_by_field_name("name")
    return node_text(name, source_bytes) if name else ""


def declared_type_names(node, name: str, source_bytes: bytes) -> list[str]:
    """Declared type text(s) of the variable / field / parameter `name` visible from `node` in this file (same
    function first, then the class fields). `var x = new T(...)` gives T; `var x = y.CreateNavigator()` gives the
    initializer text. Empty when the name is not declared in the file."""
    out: list[str] = []
    scopes = []
    s = enclosing(node, FUNCTION_LIKE)
    while s is not None:
        scopes.append(s)
        s = enclosing(s, FUNCTION_LIKE)
    cls = enclosing(node, {"class_declaration", "struct_declaration", "record_declaration"})
    if cls is not None:
        scopes.append(cls)
    for sc in scopes:
        for d in iter_nodes(sc):
            if d.type == "parameter":
                dn, dt = d.child_by_field_name("name"), d.child_by_field_name("type")
                if dn is not None and dt is not None and node_text(dn, source_bytes) == name:
                    out.append(node_text(dt, source_bytes))
            elif d.type == "variable_declarator":
                dn = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                if dn is None or node_text(dn, source_bytes) != name:
                    continue
                decl = d.parent
                dt = decl.child_by_field_name("type") if decl is not None and decl.type == "variable_declaration" else None
                ttxt = node_text(dt, source_bytes) if dt is not None else ""
                if ttxt in {"", "var"}:
                    init = [c for c in d.children if c.is_named and c is not dn]
                    ttxt = node_text(init[-1], source_bytes) if init else ""
                out.append(ttxt)
        if out:
            break
    return out


def tuple_elements(value, i: int, n: int) -> list:
    """Expressions that may supply element `i` of an `n`-element deconstruction: the i-th item of a tuple
    literal, through parentheses and the branches of a conditional / switch expression. A value that is not a
    tuple literal (a call, a variable) is opaque: the whole value stands for every element."""
    t = value.type
    if t == "tuple_expression":
        items = [next((c for c in a.children if c.is_named), None) for a in value.children if a.type == "argument"]
        return [items[i]] if len(items) == n and items[i] is not None else [value]
    if t == "parenthesized_expression":
        inner = [c for c in value.children if c.is_named]
        return tuple_elements(inner[0], i, n) if inner else [value]
    if t == "conditional_expression":
        out = []
        for b in (value.child_by_field_name("consequence"), value.child_by_field_name("alternative")):
            if b is not None:
                out.extend(tuple_elements(b, i, n))
        return out
    if t == "switch_expression":
        out = []
        for arm in value.children:
            if arm.type == "switch_expression_arm":
                vals = [c for c in arm.children if c.is_named]
                if vals:
                    out.extend(tuple_elements(vals[-1], i, n))
        return out or [value]
    return [value]


def collect_const_names(root, source_bytes: bytes) -> set[str]:
    """Names that only ever hold constant text in this file.

    `const` fields/locals, `static readonly` fields with a literal initializer, and locals initialized from
    literals/constants that are never reassigned (e.g. `var cte = @"WITH ..."; Raw(cte + @"SELECT ...")`).
    """
    names: set[str] = set()
    reassigned: set[str] = set()
    literal_locals: list[tuple[str, object]] = []
    for n in iter_nodes(root):
        if n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                reassigned.add(node_text(left, source_bytes))
            continue
        if n.type not in {"field_declaration", "local_declaration_statement"}:
            continue
        mods = {node_text(c, source_bytes) for c in n.children if c.type == "modifier"}
        is_const = "const" in mods or bool(n.children) and node_text(n.children[0], source_bytes) == "const"
        is_static_ro = {"static", "readonly"} <= mods
        for d in iter_nodes(n):
            if d.type != "variable_declarator":
                continue
            name = d.child_by_field_name("name")
            value = [c for c in d.children if c.is_named and c is not name]
            if name is None:
                continue
            if is_const or (is_static_ro and value and is_constant_expr(value[-1], set(), source_bytes)):
                names.add(node_text(name, source_bytes))
            elif n.type == "local_declaration_statement" and value:
                literal_locals.append((node_text(name, source_bytes), value[-1]))
    # Locals may build on each other (a = "x"; b = a + "y"), so resolve in declaration order.
    # A name reused for a dynamic local anywhere in the file is never treated as constant (name-based, no scopes).
    dynamic_decl: set[str] = set()
    for name, value in literal_locals:
        if name not in reassigned and name not in dynamic_decl and is_constant_expr(value, names, source_bytes):
            names.add(name)
        else:
            dynamic_decl.add(name)
            names.discard(name)
    return names


def is_constant_expr(expr, const_names: set[str], source_bytes: bytes) -> bool:
    """True if expr is built only from literals, interpolation-free strings, nameof() and known constants."""
    t = expr.type
    if t in LITERAL_NODES:
        return True
    if t == "interpolated_string_expression":
        return not any(c.type == "interpolation" for c in expr.children) or all(
            is_constant_expr(_interp_expr(c), const_names, source_bytes) for c in expr.children if c.type == "interpolation"
        )
    if t == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        return bool(inner) and is_constant_expr(inner[0], const_names, source_bytes)
    if t == "binary_expression":
        left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
        return bool(left and right) and is_constant_expr(left, const_names, source_bytes) and is_constant_expr(right, const_names, source_bytes)
    if t == "identifier":
        return node_text(expr, source_bytes) in const_names
    if t == "member_access_expression":
        name = expr.child_by_field_name("name")
        return bool(name) and node_text(name, source_bytes) in const_names
    if t == "invocation_expression":
        _, name = invocation_name(expr, source_bytes)
        return name == "nameof"
    return False


def _interp_expr(interp):
    inner = [c for c in interp.children if c.is_named and c.type not in {"interpolation_brace", "interpolation_alignment_clause", "interpolation_format_clause"}]
    return inner[0] if inner else interp


def dynamic_parts(expr, const_names: set[str], source_bytes: bytes) -> list[str]:
    """Non-constant fragments of a string-building expression (interpolations and + operands)."""
    parts = []
    t = expr.type
    if t == "interpolated_string_expression":
        for c in expr.children:
            if c.type == "interpolation":
                e = _interp_expr(c)
                if not is_constant_expr(e, const_names, source_bytes):
                    parts.append(node_text(e, source_bytes))
    elif t == "binary_expression" and node_text(expr.child_by_field_name("operator"), source_bytes) == "+":
        for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
            if side is not None:
                parts.extend(dynamic_parts(side, const_names, source_bytes))
    elif t == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        if inner:
            parts.extend(dynamic_parts(inner[0], const_names, source_bytes))
    elif not is_constant_expr(expr, const_names, source_bytes):
        parts.append(node_text(expr, source_bytes))
    return parts


def is_string_building(expr, const_names: set[str], source_bytes: bytes) -> bool:
    """Interpolated string or + concatenation that contains at least one non-constant fragment."""
    if expr.type == "interpolated_string_expression":
        return bool(dynamic_parts(expr, const_names, source_bytes))
    if expr.type == "binary_expression":
        op = expr.child_by_field_name("operator")
        if op is not None and node_text(op, source_bytes) == "+":
            return bool(dynamic_parts(expr, const_names, source_bytes))
    if expr.type == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        return bool(inner) and is_string_building(inner[0], const_names, source_bytes)
    return False


def _branch_slots(node) -> dict[int, int]:
    """Branch containers above `node` -> id of the alternative holding it (if consequence/alternative,
    switch section, try body / catch / finally)."""
    out: dict[int, int] = {}
    child, p = node, node.parent
    while p is not None:
        t = p.type
        if t == "if_statement":
            cond = p.child_by_field_name("condition")
            if cond is None or cond.id != child.id:
                out[p.id] = child.id
        elif t == "switch_body" and child.type == "switch_section":
            out[p.id] = child.id
        elif t == "try_statement" and child.type in {"block", "catch_clause", "finally_clause"}:
            out[p.id] = child.id
        child, p = p, p.parent
    return out


def _in_sibling_branches(a, b) -> bool:
    """True when nodes a and b sit in different alternatives of one if / switch / try."""
    sa = _branch_slots(a)
    if not sa:
        return False
    return any(k in sa and sa[k] != v for k, v in _branch_slots(b).items())


# --------------------------------------------------------------------------------------
# Intra-procedural taint
# --------------------------------------------------------------------------------------

class TaintAnalyzer:
    """Per-file cache of tainted local names per function-like scope."""

    def __init__(self, root, source_bytes: bytes, stored: bool = False):
        self.root = root
        self.src = source_bytes
        # stored=True adds values read back from the database (DbDataReader getters) as a second-order source.
        # Only the rules that opt in (XSS, LDAP, XPath) use such an analyzer, and report it as low.
        self.stored = stored
        self._cache: dict[tuple, dict[str, str]] = {}
        # Same-file helper methods: name -> declarations. Used for (1) return summaries (which parameters flow
        # to the return value) and (2) call-site seeding (a helper's parameter is tainted when some caller in
        # this file passes request data in that position). Still single-file: nothing crosses files.
        self.methods: dict[str, list] = {}
        self.class_names: set[str] = set()
        self.webform_inputs: set[str] = set()
        for n in iter_nodes(root):
            if n.type in {"method_declaration", "local_function_statement"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    self.methods.setdefault(node_text(name, source_bytes), []).append(n)
            elif n.type in {"class_declaration", "record_declaration", "struct_declaration"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    self.class_names.add(node_text(name, source_bytes))
            elif n.type in {"field_declaration", "property_declaration"}:
                # WebForms input controls declared in the page class: their .Text / .Value is what the user typed
                decl = n.child_by_field_name("type") or next(
                    (c.child_by_field_name("type") for c in n.children if c.type == "variable_declaration"), None)
                if decl is not None and node_text(decl, source_bytes).split(".")[-1] in WEBFORMS_INPUT_TYPES:
                    for c in iter_nodes(n):
                        if c.type == "variable_declarator" or (c.type == "identifier" and c.parent is n):
                            nm = c.child_by_field_name("name") if c.type == "variable_declarator" else c
                            if nm is None and c.type == "variable_declarator":
                                nm = next((x for x in c.children if x.type == "identifier"), None)
                            if nm is not None:
                                self.webform_inputs.add(node_text(nm, source_bytes))
        self.call_seeds: dict[tuple, str] = {}
        self._seeds_ready = not self.methods
        self._summaries: dict[int, set[int]] = {}
        self._summary_busy: set[int] = set()
        self._src_summaries: dict[tuple, str | None] = {}
        self._src_busy: set[tuple] = set()

    # ---------------------------------------------------------------- same-file helpers
    @staticmethod
    def _params(method) -> list:
        plist = method.child_by_field_name("parameters") or next(
            (c for c in method.children if c.type == "parameter_list"), None)
        return [c for c in plist.children if c.type == "parameter"] if plist is not None else []

    def _local_callees(self, inv) -> list:
        """Same-file method declarations an invocation may call (by name, arity-compatible)."""
        fn = inv.child_by_field_name("function")
        if fn is None:
            return []
        if fn.type == "identifier":
            name = node_text(fn, self.src)
        elif fn.type == "member_access_expression":
            recv = node_text(fn.child_by_field_name("expression"), self.src)
            if recv not in {"this", "base"} and recv not in self.class_names:
                return []
            name = node_text(fn.child_by_field_name("name"), self.src)
        else:
            return []
        argc = len(call_arguments(inv))
        return [m for m in self.methods.get(name, []) if len(self._params(m)) >= argc]

    def _ensure_seeds(self):
        if self._seeds_ready:
            return
        self._seeds_ready = True  # set first: tainted() below must not re-enter
        invocations = [n for n in iter_nodes(self.root) if n.type == "invocation_expression" and self._local_callees(n)]
        for _ in range(3):  # small fixed point: helper -> helper chains
            self._cache.clear()
            self._src_summaries.clear()
            seeds: dict[tuple, str] = {}
            for inv in invocations:
                scope = self.scope_of(inv)
                if scope is None:
                    continue
                t = self.tainted(scope)
                args = call_arguments(inv)
                name = invocation_name(inv, self.src)[1]
                for m in self._local_callees(inv):
                    for i, a in enumerate(args):
                        o = self.expr_taint(a, t)
                        if o and (m.id, i) not in seeds:
                            seeds[(m.id, i)] = f"{o} -> passed to {name}() at line {line_of(inv)}"
            if seeds == self.call_seeds:
                break
            self.call_seeds = seeds
        self._cache.clear()
        self._src_summaries.clear()

    def returns_param(self, method) -> set[int]:
        """Indexes of parameters whose data can reach this method's return value."""
        if method.id in self._summaries:
            return self._summaries[method.id]
        if method.id in self._summary_busy:
            return set()
        self._summary_busy.add(method.id)
        out: set[int] = set()
        body = method.child_by_field_name("body") or next(
            (c for c in method.children if c.type == "arrow_expression_clause"), None)
        if body is not None:
            for i, prm in enumerate(self._params(method)):
                pname = prm.child_by_field_name("name")
                if pname is None:
                    continue
                taint = {node_text(pname, self.src): "#param"}
                self._propagate(body, taint, "any")
                rets = [body] if body.type == "arrow_expression_clause" else [
                    r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
                for r in rets:
                    vals = [c for c in r.children if c.is_named]
                    if vals and self.expr_taint(vals[-1], taint):
                        out.add(i)
                        break
        self._summary_busy.discard(method.id)
        self._summaries[method.id] = out
        return out

    def scope_of(self, node):
        return enclosing(node, FUNCTION_LIKE)

    def tainted(self, scope, mode: str = "any") -> dict[str, str]:
        """Map local name -> origin, for names tainted at any point in this scope.

        mode="any":     tainted data anywhere in the value (SQL, command line, path, HTML).
        mode="leading": tainted data controls the START of the value (scheme/host of a URL), used for
                        SSRF and open redirect, where a fixed origin + tainted query string is not exploitable.
        """
        if scope is None:
            return {}
        self._ensure_seeds()
        key = (scope.id, mode)
        if key in self._cache:
            return self._cache[key]
        parent_scope = self.scope_of(scope)
        taint = dict(self.tainted(parent_scope, mode)) if parent_scope is not None else {}
        taint.update(self._seed_params(scope))
        self._cache[key] = taint  # provisional, guards recursion
        body = scope.child_by_field_name("body") or scope
        self._propagate(body, taint, mode)
        self._cache[key] = taint
        return taint

    def _propagate(self, body, taint: dict, mode: str):
        sites: dict[str, object] = {}  # name -> node that last tainted it (for branch-union decisions)
        for n in iter_nodes(body, FUNCTION_LIKE):
            if n is not body and n.type in FUNCTION_LIKE:
                continue
            if n.type == "variable_declarator":
                name = n.child_by_field_name("name")
                vals = [c for c in n.children if c.is_named and c is not name and c.type != "bracketed_argument_list"]
                if name is None:
                    pat = next((c for c in n.children if c.type == "tuple_pattern"), None)  # var (a, b) = ...
                    if pat is not None and vals:
                        self._deconstruct(taint, [c for c in pat.children if c.is_named], vals[-1], mode, n, sites)
                    continue
                if not vals:
                    continue
                self._assign(taint, node_text(name, self.src), vals[-1], mode, n, sites)
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    self._assign(taint, node_text(left, self.src), right, mode, n, sites)
                elif left is not None and right is not None and left.type == "tuple_expression":  # (a, b) = ...
                    targets = [next((c for c in a.children if c.is_named), None) for a in left.children if a.type == "argument"]
                    targets = [t.children[-1] if t is not None and t.type == "declaration_expression" else t for t in targets]
                    self._deconstruct(taint, targets, right, mode, n, sites)
            elif n.type == "foreach_statement":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    self._assign(taint, node_text(left, self.src), right, "any", n, sites)
            elif n.type == "invocation_expression" and mode == "any":
                self._builder_append(n, taint, sites)

    def _builder_append(self, inv, taint: dict, sites: dict):
        """`sb.Append(x)` / `sb.AppendFormat(fmt, x)` / `sb.Append(a).Append(b)`: the builder takes the taint of
        what is appended (a builder is never untainted by a later clean append)."""
        fn = inv.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            return
        name = node_text(fn.child_by_field_name("name"), self.src).split("<")[0]
        if name not in BUILDER_APPENDS:
            return
        root = fn.child_by_field_name("expression")
        while root is not None and root.type == "invocation_expression":  # sb.Append(a).Append(b)
            rfn = root.child_by_field_name("function")
            if rfn is None or rfn.type != "member_access_expression" or node_text(
                    rfn.child_by_field_name("name"), self.src) not in BUILDER_APPENDS:
                return
            root = rfn.child_by_field_name("expression")
        if root is None or root.type != "identifier":
            return
        for a in call_arguments(inv):
            origin = self.expr_taint(a, taint)
            if origin:
                taint[node_text(root, self.src)] = origin
                sites[node_text(root, self.src)] = inv
                return

    def _deconstruct(self, taint: dict, targets: list, value, mode: str, node, sites: dict):
        """`var (a, b) = value` / `(a, b) = value`: each name takes the taint of its own element only."""
        for i, tgt in enumerate(targets):
            if tgt is None or tgt.type != "identifier":
                continue  # discards, nested patterns, members: not tracked
            elems = tuple_elements(value, i, len(targets))
            leading = mode == "leading"
            origin = next((o for e in elems if (o := (self.leading_taint(e, taint) if leading else self.expr_taint(e, taint)))), None)
            name = node_text(tgt, self.src)
            if origin:
                taint[name] = origin
                sites[name] = node
            elif name in taint and sites.get(name) is not None and _in_sibling_branches(sites[name], node):
                continue
            else:
                taint.pop(name, None)
                sites.pop(name, None)

    def _assign(self, taint: dict, name: str, value, mode: str = "any", node=None, sites: dict | None = None):
        origin = self.leading_taint(value, taint) if mode == "leading" else self.expr_taint(value, taint)
        if origin:
            taint[name] = origin
            if sites is not None:
                sites[name] = node
        else:
            # A clean assignment in one branch (else / other case / catch) must not erase taint another
            # branch of the same if / switch / try may have set: taint is the union over branches.
            site = sites.get(name) if sites is not None else None
            if site is not None and node is not None and name in taint and _in_sibling_branches(site, node):
                return
            taint.pop(name, None)
            if sites is not None:
                sites.pop(name, None)

    def returns_source(self, method, mode: str = "any") -> str | None:
        """Origin if this same-file method returns request data (a getter such as `private string GetInput()`)."""
        key = (method.id, mode)
        if key in self._src_summaries:
            return self._src_summaries[key]
        if key in self._src_busy:
            return None
        self._src_busy.add(key)
        out = None
        body = method.child_by_field_name("body") or next(
            (c for c in method.children if c.type == "arrow_expression_clause"), None)
        if body is not None:
            taint = self.tainted(method, mode)
            rets = [body] if body.type == "arrow_expression_clause" else [
                r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            for r in rets:
                vals = [c for c in r.children if c.is_named]
                if not vals:
                    continue
                out = self.leading_taint(vals[-1], taint) if mode == "leading" else self.expr_taint(vals[-1], taint)
                if out:
                    break
        self._src_busy.discard(key)
        self._src_summaries[key] = out
        return out

    def leading_taint(self, expr, taint: dict[str, str]) -> str | None:
        """Origin if tainted data controls the beginning of expr's string value (e.g. a URL's scheme/host)."""
        t = expr.type
        if t in {"identifier", "member_access_expression", "element_access_expression"}:
            return self.expr_taint(expr, taint)
        if t == "parenthesized_expression" or t == "cast_expression":
            inner = [c for c in expr.children if c.is_named]
            return self.leading_taint(inner[-1], taint) if inner else None
        if t == "interpolated_string_expression":
            for c in expr.children:
                if c.type == "interpolation":
                    return self.expr_taint(_interp_expr(c), taint)
                if c.type in {"string_content", "interpolated_verbatim_string_text", "interpolated_raw_string_text",
                              "string_literal_content"} and node_text(c, self.src).strip():
                    return None
            return None
        if t == "binary_expression":
            op = expr.child_by_field_name("operator")
            if op is not None and node_text(op, self.src) == "??":
                for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
                    hit = self.leading_taint(side, taint) if side is not None else None
                    if hit:
                        return hit
                return None
            if op is not None and node_text(op, self.src) == "+":
                left = expr.child_by_field_name("left")
                return self.leading_taint(left, taint) if left is not None else None
            return None
        if t == "conditional_expression":
            for b in (expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")):
                hit = self.leading_taint(b, taint) if b is not None else None
                if hit:
                    return hit
            return None
        if t == "object_creation_expression":
            ctype = expr.child_by_field_name("type")
            if ctype is not None and node_text(ctype, self.src).split(".")[-1] in {"Uri", "UriBuilder"}:
                args = call_arguments(expr)
                return self.leading_taint(args[0], taint) if len(args) == 1 else None
            return None
        if t == "invocation_expression":
            _, name = invocation_name(expr, self.src)
            fn = expr.child_by_field_name("function")
            if name in STRING_PASSTHROUGH and fn is not None and fn.type == "member_access_expression":
                recv = fn.child_by_field_name("expression")
                return self.leading_taint(recv, taint) if recv is not None else None
            if name == "Format" and fn is not None and node_text(fn, self.src).replace(" ", "") in {
                    "string.Format", "String.Format", "System.String.Format"}:
                fargs = call_arguments(expr)
                lead = re.match(r'@?"\s*\{(\d+)', node_text(fargs[0], self.src)) if fargs else None
                if lead and int(lead.group(1)) + 1 < len(fargs):  # string.Format("{0}.asp?x", url): url leads
                    return self.leading_taint(fargs[int(lead.group(1)) + 1], taint)
                return None
            if name in {"Get", "GetValues"} and fn is not None and fn.type == "member_access_expression":
                recv = fn.child_by_field_name("expression")  # Request.Params.Get("x"), Request.Form.Get("x")
                if recv is not None and REQUEST_SOURCE_RE.search(node_text(recv, self.src)):
                    return self.expr_taint(expr, taint)
            args = call_arguments(expr)
            for m in self._local_callees(expr):
                for i in self.returns_param(m):
                    if i < len(args):
                        hit = self.leading_taint(args[i], taint)
                        if hit:
                            return f"{hit} -> returned by {name}()"
                src = self.returns_source(m, "leading")
                if src:
                    return f"{src} -> returned by {name}()"
            return None
        return None

    def _seed_params(self, scope, call_site: bool = True) -> dict[str, str]:
        params = scope.child_by_field_name("parameters")
        if params is None:
            params = next((c for c in scope.children if c.type == "parameter_list"), None)
        if params is None:
            return {}
        is_endpoint = False
        if scope.type == "method_declaration":
            is_endpoint = bool(extract_attribute_names(scope, self.src) & HTTP_ATTR_NAMES)
        elif scope.type == "lambda_expression":
            is_endpoint = self._is_map_lambda(scope)
        out = {}
        for p in params.children:
            if p.type != "parameter":
                continue
            name = p.child_by_field_name("name")
            ptype = p.child_by_field_name("type")
            if name is None:
                continue
            attrs = extract_attribute_names(p, self.src)
            type_txt = node_text(ptype, self.src).replace(" ", "") if ptype is not None else ""
            text_type = bool(TEXT_TYPE_RE.match(type_txt))
            pname = node_text(name, self.src)
            if attrs & FROM_ATTR_NAMES and (text_type or "FromBody" in attrs or "FromBodyAttribute" in attrs):
                out[pname] = f"request parameter '{pname}' ([{sorted(attrs & FROM_ATTR_NAMES)[0]}])"
            elif is_endpoint and text_type:
                out[pname] = f"endpoint parameter '{pname}'"
        for i, prm in enumerate(self._params(scope)) if scope.type in {"method_declaration", "local_function_statement"} else []:
            pn = prm.child_by_field_name("name")
            if call_site and pn is not None and (scope.id, i) in self.call_seeds:
                out.setdefault(node_text(pn, self.src), self.call_seeds[(scope.id, i)])
        return out

    def _is_map_lambda(self, lam) -> bool:
        arg = lam.parent
        if arg is None or arg.type != "argument":
            return False
        inv = enclosing(arg, {"invocation_expression"})
        if inv is None:
            return False
        _, name = invocation_name(inv, self.src)
        return name in MAP_METHODS

    def expr_taint(self, expr, taint: dict[str, str]) -> str | None:
        """Origin description if expr carries tainted data into its value, else None."""
        t = expr.type
        if t in LITERAL_NODES:
            return None
        if t == "identifier":
            return taint.get(node_text(expr, self.src))
        txt = node_text(expr, self.src)
        if t == "member_access_expression":
            name = expr.child_by_field_name("name")
            if name is not None and node_text(name, self.src) in NON_PROPAGATING_MEMBERS:
                return None
            if REQUEST_SOURCE_RE.search(txt) and not self._safe_server_var(expr):
                return f"HTTP request data '{short(txt, 60)}'"
            recv = expr.child_by_field_name("expression")
            if (name is not None and node_text(name, self.src) in {"Text", "Value"} and recv is not None
                    and node_text(recv, self.src).removeprefix("this.") in self.webform_inputs):
                return f"WebForms input '{short(txt, 60)}'"
            return self.expr_taint(recv, taint) if recv is not None else None
        if t == "invocation_expression":
            _, name = invocation_name(expr, self.src)
            if self.stored and name in READER_GETTERS and self._is_db_reader(expr):
                return f"database value '{short(txt, 50)}' (stored data)"
            if (name in NUMERIC_SANITIZERS or name in ENCODERS or SANITIZER_NAME_RE.match(name)
                    or name in {"GetFileName", "GetFileNameWithoutExtension", "nameof", "GetType"}):
                return None
            fn = expr.child_by_field_name("function")
            if fn is not None and fn.type == "member_access_expression":
                recv = fn.child_by_field_name("expression")
                hit = self.expr_taint(recv, taint) if recv is not None else None
                if hit:
                    return hit
            # Intra-procedural: arguments only flow through well-known string/path builders. The result of the
            # project's own helpers is unknown (often validated/resolved), so it is not assumed tainted.
            if name in STRING_BUILDERS:
                for a in call_arguments(expr):
                    hit = self.expr_taint(a, taint)
                    if hit:
                        return hit
            args = call_arguments(expr)
            for m in self._local_callees(expr):
                for i in self.returns_param(m):
                    if i < len(args):
                        hit = self.expr_taint(args[i], taint)
                        if hit:
                            return f"{hit} -> returned by {name}()"
                src = self.returns_source(m)
                if src:
                    return f"{src} -> returned by {name}()"
            return None
        if t == "element_access_expression":
            if REQUEST_SOURCE_RE.search(txt) and not self._safe_server_var(expr):
                return f"HTTP request data '{short(txt, 60)}'"
            recv = expr.child_by_field_name("expression")
            if self.stored and recv is not None and self._is_db_reader(expr, recv):
                return f"database value '{short(txt, 50)}' (stored data)"
            return self.expr_taint(recv, taint) if recv is not None else None
        if t == "binary_expression":
            op = expr.child_by_field_name("operator")
            if op is not None and node_text(op, self.src) in COMPARISON_OPS:
                return None
        if t in {"is_pattern_expression", "is_expression", "typeof_expression", "sizeof_expression",
                 "default_expression", "lambda_expression", "anonymous_method_expression"}:
            return None
        if t == "conditional_expression":
            branches = [expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")]
            for b in branches:
                if b is not None:
                    hit = self.expr_taint(b, taint)
                    if hit:
                        return hit
            return None
        if t == "switch_expression":
            for arm in expr.children:
                if arm.type == "switch_expression_arm":
                    vals = [c for c in arm.children if c.is_named]
                    if vals:
                        hit = self.expr_taint(vals[-1], taint)
                        if hit:
                            return hit
            return None
        if t == "cast_expression":
            ctype = expr.child_by_field_name("type")
            if ctype is not None and node_text(ctype, self.src) in {"int", "long", "Guid", "bool", "double", "decimal"}:
                return None
        for c in expr.children:
            if c.is_named:
                hit = self.expr_taint(c, taint)
                if hit:
                    return hit
        return None

    def _is_db_reader(self, expr, recv=None) -> bool:
        """`reader.GetString(i)` / `reader["col"]` where `reader` is declared as a data reader or built by
        ExecuteReader() in this file."""
        if recv is None:
            fn = expr.child_by_field_name("function")
            recv = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        if recv is None or recv.type != "identifier":
            return False
        return any(DB_READER_RE.search(t) for t in declared_type_names(expr, node_text(recv, self.src), self.src))

    def _safe_server_var(self, expr) -> bool:
        """`Request.ServerVariables["REMOTE_ADDR"]` and other keys the web server fills in itself."""
        node = expr
        for _ in range(3):
            txt = node_text(node, self.src)
            if "ServerVariables" not in txt:
                return False
            # Only the access that directly wraps ServerVariables counts; never a larger expression.
            if SERVER_VAR_SAFE_RE.match(txt):
                return True
            if node.parent is None:
                return False
            node = node.parent
        return False

    def typed_safe_names(self, scope) -> set[str]:
        """Locals/params that hold numeric, bool or Guid values (cannot carry injection payloads)."""
        out: set[str] = set()
        curr = scope
        while curr is not None:
            for n in iter_nodes(curr, FUNCTION_LIKE):
                if n.type == "parameter":
                    ptype, name = n.child_by_field_name("type"), n.child_by_field_name("name")
                    if ptype is not None and name is not None and SAFE_TYPE_RE.match(node_text(ptype, self.src).replace(" ", "")):
                        out.add(node_text(name, self.src))
                elif n.type == "variable_declaration":
                    dtype = n.child_by_field_name("type")
                    dtxt = node_text(dtype, self.src).replace(" ", "") if dtype is not None else ""
                    for d in n.children:
                        if d.type != "variable_declarator":
                            continue
                        name = d.child_by_field_name("name")
                        vals = [c for c in d.children if c.is_named and c is not name]
                        if name is None:
                            continue
                        if SAFE_TYPE_RE.match(dtxt):
                            out.add(node_text(name, self.src))
                        elif vals and vals[-1].type == "invocation_expression":
                            recv, meth = invocation_name(vals[-1], self.src)
                            if meth in {"Parse", "ToInt32", "ToInt64", "NewGuid"} and (
                                    recv.split(".")[-1] in SAFE_TYPE_NAMES or meth.startswith("To") or meth == "NewGuid"):
                                out.add(node_text(name, self.src))
            curr = self.scope_of(curr)
        return out

    def guarded_names(self, scope, patterns: list[re.Pattern]) -> set[str]:
        """Local names that appear in an if/guard condition together with a validation pattern."""
        if scope is None:
            return set()
        body = scope.child_by_field_name("body") or scope
        guarded = set()
        for n in iter_nodes(body, FUNCTION_LIKE):
            cond = None
            if n.type in {"if_statement", "while_statement"}:
                cond = n.child_by_field_name("condition")
            elif n.type == "invocation_expression":
                _, name = invocation_name(n, self.src)
                if name.lower().startswith(("validate", "ensure", "assert", "throwif", "guard")):
                    cond = n
            if cond is None:
                continue
            ctext = node_text(cond, self.src)
            if any(p.search(ctext) for p in patterns):
                for idn in iter_nodes(cond):
                    if idn.type == "identifier":
                        guarded.add(node_text(idn, self.src))
        return guarded


def stored_taint(ctx: dict, node, expr) -> str | None:
    """Second-order origin of `expr` (a value read back from the database), or None. A separate analyzer so that
    only the rules that opt in (XSS, LDAP, XPath) ever see database values as a source; they report it as low."""
    if expr is None:
        return None
    ta = ctx.get("_stored_taint")
    if ta is None:
        base = ctx["taint"]
        has_reader = b"DataReader" in base.src or b"ExecuteReader" in base.src
        ta = ctx["_stored_taint"] = TaintAnalyzer(base.root, base.src, stored=True) if has_reader else False
    if not ta:
        return None
    scope = ta.scope_of(node)
    if scope is None:
        return None
    origin = ta.expr_taint(expr, ta.tainted(scope))
    return origin if origin and "(stored data)" in origin else None
