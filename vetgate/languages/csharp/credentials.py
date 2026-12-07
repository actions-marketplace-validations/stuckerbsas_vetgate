"""HARDCODED_SECRET at credential sinks: a literal that reaches the secret parameter of a credential API through
locals, constants, fields, properties, default parameters, object initializers, tuples, switch / ternary arms, string
concatenation and same-file helpers. The finding is placed on the sink (the code that consumes the secret).

A value that can only be literals is high; a literal that is one of several possible values (a hard-coded fallback next
to a configuration read) is low. Placeholders (`<password>`, `${DB_PASS}`, `changeme`) and test code are skipped."""
import re

from .common import (STRING_NODES, call_arguments, enclosing, invocation_name, iter_nodes, line_of, make_finding,
                     node_text, type_core)

# type -> index of the secret argument
CRED_CTORS = {
    "NetworkCredential": 1, "X509Certificate2": 1, "X509Certificate": 1, "BasicAWSCredentials": 1, "SessionAWSCredentials": 1,
    "StorageSharedKeyCredential": 1, "AzureKeyCredential": 0, "AzureSasCredential": 0, "ClientSecretCredential": 2,
    "UsernamePasswordCredential": 1, "ClientCredential": 1,
    "ApiKeyCredentials": 0, "TokenCredentials": 0,
    "BasicAuthenticator": 1, "HttpBasicAuthenticator": 1, "JwtAuthenticator": 0, "OAuth2AuthorizationRequestHeaderAuthenticator": 0,
    "MongoCredential": 2, "PlainTextSecret": 0, "KeyedHashAlgorithm": 0, "AesGcm": 0, "AesCcm": 0,
}
CRED_METHODS = {"WithClientSecret": 0, "SetPassword": 0, "SetBasicAuth": 1, "UseBasicAuthentication": 1, "CreateFromPlainText": 0,
                "LoginAsync": 1, "Authenticate": 1, "Bind": 1, "SetCredentials": 1, "WithPassword": 0, "WithApiKey": 0,
                "FromPassword": 0, "CreateFromPassword": 0, "AddBasicAuth": 1}
HEADER_SCHEMES = {"bearer", "basic", "token"}
PLACEHOLDER_RE = re.compile(
    r"(?i)^\s*$|^[<{\[%$#]|\bx{4,}|\*{3,}|your[_ -]?(?:pass|secret|key|token|password)|"
    r"^(?:changeme|change_me|change-me|changeit|password|pass|passwd|secret|token|key|apikey|api_key|test|example|string|null|none|todo|dummy|placeholder|"
    r"redacted|sample|demo|foo|bar|abc|abc123|123456|empty|n/?a)$|^(.)\1+$|<[^>]+>|\$\{|\{\{|%\w+%")


def _placeholder(text: str) -> bool:
    t = text.strip()
    return len(t) < 3 or bool(PLACEHOLDER_RE.search(t))


def _unwrap(e):
    while e is not None and e.type in {"argument", "parenthesized_expression", "await_expression", "cast_expression",
                                       "checked_expression", "suppress_nullable_warning_expression"}:
        kids = [c for c in e.children if c.is_named]
        e = kids[-1] if kids else None
    return e


class LiteralResolver:
    """What literal text an expression can hold: (set of literals, whether some other, unknown value is possible)."""

    PASS = {"Trim", "TrimEnd", "TrimStart", "ToString", "ToLower", "ToLowerInvariant", "ToUpper", "ToUpperInvariant", "Normalize",
            "GetBytes", "FromBase64String", "ToCharArray", "Replace", "Substring", "Concat", "Format", "SecureString"}

    def __init__(self, ta, src: bytes):
        self.ta, self.src = ta, src
        self._busy: set = set()

    def values(self, expr, depth: int = 14):
        expr = _unwrap(expr)
        if expr is None or depth < 0:
            return set(), True
        t = expr.type
        if t in STRING_NODES and t != "interpolated_string_expression":
            return {node_text(expr, self.src).strip('@$"')}, False
        if t == "interpolated_string_expression":
            holes = [c for c in expr.children if c.type == "interpolation"]
            if not holes:
                return {node_text(expr, self.src).lstrip("$@").strip('"')}, False
            lits, dyn = set(), False
            for h in holes:
                inner = next((c for c in h.children if c.is_named and c.type not in {"interpolation_brace", "interpolation_format_clause"}), None)
                l, d = self.values(inner, depth - 1)
                lits |= l
                dyn = dyn or d
            return lits, dyn
        if t == "binary_expression":
            op = expr.child_by_field_name("operator")
            ot = node_text(op, self.src) if op is not None else ""
            if ot == "+":
                return self._concat([expr.child_by_field_name("left"), expr.child_by_field_name("right")], depth)
            if ot == "??":
                ll, ld = self.values(expr.child_by_field_name("left"), depth - 1)
                rl, rd = self.values(expr.child_by_field_name("right"), depth - 1)
                return ll | rl, ld or rd
            return set(), True
        if t == "conditional_expression":
            a = self.values(expr.child_by_field_name("consequence"), depth - 1)
            b = self.values(expr.child_by_field_name("alternative"), depth - 1)
            return a[0] | b[0], a[1] or b[1]
        if t == "switch_expression":
            lits, dyn = set(), False
            for arm in (c for c in expr.children if c.type == "switch_expression_arm"):
                kids = [c for c in arm.children if c.is_named]
                l, d = self.values(kids[-1] if kids else None, depth - 1)
                lits |= l
                dyn = dyn or d
            return lits, dyn
        if t in {"array_creation_expression", "implicit_array_creation_expression", "initializer_expression"}:
            init = expr if expr.type == "initializer_expression" else next((c for c in expr.children if c.type == "initializer_expression"), None)
            if init is not None:
                elems = [c for c in init.children if c.is_named]
                if elems and all(c.type == "integer_literal" for c in elems) and len(elems) >= 8:
                    return {"<bytes>" + ",".join(node_text(c, self.src) for c in elems[:8])}, False
            return set(), True
        if t == "null_literal":
            return set(), False  # no value: only the other alternatives of a `??` / default parameter count
        if t == "identifier":
            return self._name(expr, node_text(expr, self.src), depth)
        if t == "member_access_expression":
            return self._member(expr, depth)
        if t == "invocation_expression":
            return self._call(expr, depth)
        if t == "element_access_expression":
            return self._element(expr, depth)
        return set(), True

    def _element(self, expr, depth: int):
        """`items[0]` of a local list that was filled with Add / Insert before the use (or built with an initializer)."""
        recv = expr.child_by_field_name("expression")
        scope = enclosing(expr, {"method_declaration", "local_function_statement", "lambda_expression", "constructor_declaration"})
        if recv is None or recv.type != "identifier" or scope is None:
            return set(), True
        name = node_text(recv, self.src)
        lits, dyn, found = set(), False, False
        for n in iter_nodes(scope):
            if n.start_byte >= expr.start_byte:
                continue
            if n.type == "invocation_expression":
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "member_access_expression" and node_text(
                        fn.child_by_field_name("expression"), self.src) == name:
                    mn = node_text(fn.child_by_field_name("name"), self.src)
                    a = call_arguments(n)
                    if mn in {"Add", "Insert", "Push", "Enqueue"} and a:
                        found = True
                        l, d = self.values(a[-1], depth - 1)
                        lits |= l
                        dyn = dyn or d
                    elif mn in {"Clear", "Remove", "RemoveAt", "Sort", "Reverse", "AddRange"}:
                        return set(), True
            elif n.type == "variable_declarator":
                dn = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
                if dn is not None and node_text(dn, self.src) == name:
                    val = next((c for c in n.children if c.is_named and c.id != dn.id), None)
                    if val is not None and val.type == "equals_value_clause":
                        val = next((c for c in val.children if c.is_named), None)
                    init = next((c for c in val.children if c.type == "initializer_expression"), None) if val is not None else None
                    if init is not None:
                        for c in init.children:
                            if c.is_named:
                                found = True
                                l, d = self.values(c, depth - 1)
                                lits |= l
                                dyn = dyn or d
        return (lits, dyn) if found else (set(), True)

    def _concat(self, parts, depth: int):
        """Join the possible values of the parts in order. A part that is unknown makes the result a set of fragments
        (still worth reporting, as a lower-confidence finding)."""
        acc, dyn = {""}, False
        for p in parts:
            vals, d = self.values(p, depth - 1)
            dyn = dyn or d
            if not vals:
                continue
            acc = {a + v for a in acc for v in vals} if len(acc) * len(vals) <= 64 else {a + v for a in list(acc)[:8] for v in list(vals)[:8]}
        return {a for a in acc if a}, dyn

    # ---------------------------------------------------------------- names
    def _name(self, ident, name: str, depth: int):
        key = (ident.id, name)
        if key in self._busy:
            return set(), True
        self._busy.add(key)
        try:
            scope = enclosing(ident, {"method_declaration", "local_function_statement", "lambda_expression", "constructor_declaration",
                                      "accessor_declaration", "operator_declaration"})
            lits, dyn, found = set(), False, False
            if scope is not None:
                for p in self.ta._params(scope):
                    pn = p.child_by_field_name("name")
                    if pn is not None and node_text(pn, self.src) == name:
                        return self._param(scope, p, name, depth)
                found, lits, dyn = self._locals(scope, ident, name, depth)
            if found:
                return lits, dyn
            return self._class_member(ident, name, depth)
        finally:
            self._busy.discard(key)

    def _locals(self, scope, use, name: str, depth: int):
        lits, dyn, found = set(), False, False
        for n in iter_nodes(scope):
            if n.start_byte >= use.start_byte:
                continue
            rhs = None
            if n.type == "variable_declarator" and not any(c.type == "tuple_pattern" for c in n.children):
                nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
                if nm is not None and node_text(nm, self.src) == name:
                    kids = [c for c in n.children if c.is_named and c.id != nm.id]
                    rhs = kids[-1] if kids else None
                    if rhs is not None and rhs.type == "equals_value_clause":
                        rhs = next((c for c in rhs.children if c.is_named), None)
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and node_text(left, self.src) == name:
                    op = n.child_by_field_name("operator")
                    rhs = n.child_by_field_name("right")
                    if op is not None and node_text(op, self.src) not in {"=", "??="}:
                        found, dyn = True, True if node_text(op, self.src) != "+=" else dyn
                        if node_text(op, self.src) == "+=" and rhs is not None:
                            l, d = self.values(rhs, depth - 1)
                            lits |= l
                            dyn = dyn or d
                        rhs = None
                elif left is not None and left.type == "tuple_expression":
                    elems = [c for c in left.children if c.type == "argument"]
                    for i, e in enumerate(elems):
                        if node_text(e, self.src).replace("var ", "").strip() == name:
                            rr = _unwrap(n.child_by_field_name("right"))
                            if rr is not None and rr.type == "tuple_expression":
                                parts = [c for c in rr.children if c.type == "argument"]
                                if i < len(parts):
                                    found = True
                                    l, d = self.values(parts[i], depth - 1)
                                    lits |= l
                                    dyn = dyn or d
            if n.type == "variable_declarator" and any(c.type == "tuple_pattern" for c in n.children):
                pat = next(c for c in n.children if c.type == "tuple_pattern")
                names = [node_text(c, self.src) for c in pat.children if c.type == "identifier"]
                if name in names:
                    idx = names.index(name)
                    rr = _unwrap([c for c in n.children if c.is_named and c.type != "tuple_pattern"][-1])
                    if rr is not None and rr.type == "tuple_expression":
                        parts = [c for c in rr.children if c.type == "argument"]
                        if idx < len(parts):
                            found = True
                            l, d = self.values(parts[idx], depth - 1)
                            lits |= l
                            dyn = dyn or d
            if rhs is not None:
                found = True
                l, d = self.values(rhs, depth - 1)
                lits |= l
                dyn = dyn or d
            elif n.type == "argument" and re.match(r"\s*(?:out|ref)\s", node_text(n, self.src)) and re.search(
                    r"\b" + re.escape(name) + r"\b", node_text(n, self.src)):
                found, dyn = True, True
        return found, lits, dyn

    def _param(self, method, prm, name: str, depth: int):
        """Default value plus whatever the same-file call sites pass."""
        lits, dyn = set(), False
        kids = [c for c in prm.children if c.is_named]
        eq = any(c.type == "=" for c in prm.children)
        dv = _unwrap(kids[-1]) if eq and kids else None
        idx = [p.id for p in self.ta._params(method)].index(prm.id)
        sites = [inv for inv in iter_nodes(self.ta.root) if inv.type == "invocation_expression" and method in self.ta._local_callees(inv)]
        if not sites:
            if dv is not None:
                return self.values(dv, depth - 1)
            return set(), True
        for inv in sites:
            args = call_arguments(inv)
            if idx < len(args):
                l, d = self.values(args[idx], depth - 1)
            elif dv is not None:
                l, d = self.values(dv, depth - 1)
            else:
                l, d = set(), True
            lits |= l
            dyn = dyn or d
        return lits, dyn

    def _class_member(self, at, name: str, depth: int, cls=None):
        cls = cls or enclosing(at, {"class_declaration", "struct_declaration", "record_declaration"})
        if cls is None:
            return set(), True
        key = name.removeprefix("this.")
        lits, dyn, found = set(), False, False
        for d in iter_nodes(cls):
            rhs = None
            if d.type == "variable_declarator" and d.parent is not None and d.parent.parent is not None and d.parent.parent.type == "field_declaration":
                dn = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                if dn is not None and node_text(dn, self.src) == key:
                    kids = [c for c in d.children if c.is_named and c.id != dn.id]
                    rhs = kids[-1] if kids else None
                    if rhs is not None and rhs.type == "equals_value_clause":
                        rhs = next((c for c in rhs.children if c.is_named), None)
                    found = True
                    if rhs is None:
                        dyn = True
            elif d.type == "property_declaration":
                pn = d.child_by_field_name("name")
                if pn is not None and node_text(pn, self.src) == key:
                    found = True
                    arrow = next((c for c in d.children if c.type == "arrow_expression_clause"), None)
                    after_eq = any(c.type == "=" for c in d.children)
                    last = [c for c in d.children if c.is_named][-1]
                    rhs = _unwrap(last) if after_eq else (
                        _unwrap(next((c for c in arrow.children if c.is_named), None)) if arrow is not None else None)
                    mods = {node_text(c, self.src) for c in d.children if c.type == "modifier"}
                    acc = next((c for c in d.children if c.type == "accessor_list"), None)
                    if self._assigned_elsewhere(key, cls):
                        dyn = True  # another class of this file assigns it: the literal is one possible value
                    if rhs is None:
                        dyn = True
            elif d.type == "assignment_expression":
                left = d.child_by_field_name("left")
                if left is not None and node_text(left, self.src).removeprefix("this.") == key and d.start_byte != at.start_byte:
                    rhs = d.child_by_field_name("right")
                    found = True
            if rhs is not None:
                l, dd = self.values(rhs, depth - 1)
                lits |= l
                dyn = dyn or dd
        if not found:
            return set(), True
        return lits, dyn

    def _assigned_elsewhere(self, member: str, own_cls) -> bool:
        """An assignment `x.member = value` outside `own_cls` (a binder or caller that sets the property)."""
        for n in iter_nodes(self.ta.root):
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "member_access_expression" and node_text(
                        left.child_by_field_name("name"), self.src) == member and not (
                        own_cls.start_byte <= n.start_byte < own_cls.end_byte):
                    return True
        return False

    def _member(self, expr, depth: int):
        recv, nm = expr.child_by_field_name("expression"), expr.child_by_field_name("name")
        if recv is None or nm is None:
            return set(), True
        name = node_text(nm, self.src)
        rt = node_text(recv, self.src)
        if rt == "this":
            return self._class_member(expr, name, depth)
        if recv.type == "object_creation_expression":  # `new Holder { Value = x }.Value`
            init = next((c for c in recv.children if c.type == "initializer_expression"), None)
            lits, dyn, got = set(), False, False
            for a in (init.children if init is not None else []):
                if a.type == "assignment_expression" and node_text(a.child_by_field_name("left"), self.src) == name:
                    l, d = self.values(a.child_by_field_name("right"), depth - 1)
                    lits |= l
                    dyn = dyn or d
                    got = True
            if got:
                return lits, dyn
        # `Creds.Sql` / `Config.Secret`: a class of this file
        for c in self.ta.classes_by_name.get(rt.split(".")[-1], []):
            return self._class_member(expr, name, depth, cls=c)
        # `_settings.Secret` where the field / parameter is typed with a class of this file
        tn = self.ta.expr_type(recv, expr)
        if tn:
            hit = False
            lits, dyn = set(), False
            for c in self.ta.classes_for_type(type_core(tn)):
                l, d = self._class_member(expr, name, depth, cls=c)
                lits |= l
                dyn = dyn or d
                hit = hit or bool(l)
            if hit:
                return lits, dyn
        # `o.Secret` where `o` is built in this scope with an initializer or from a class with a literal property default
        if recv.type == "identifier":
            scope = enclosing(expr, {"method_declaration", "local_function_statement", "lambda_expression", "constructor_declaration"})
            if scope is not None:
                lits, dyn, hit = set(), False, False
                for n in iter_nodes(scope):
                    if n.start_byte >= expr.start_byte:
                        continue
                    if n.type == "variable_declarator":
                        dn = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
                        if dn is not None and node_text(dn, self.src) == rt:
                            kids = [c for c in n.children if c.is_named and c.id != dn.id]
                            val = _unwrap(kids[-1]) if kids else None
                            if val is not None and val.type == "equals_value_clause":
                                val = _unwrap(next((c for c in val.children if c.is_named), None))
                            if val is not None and val.type in {"object_creation_expression", "implicit_object_creation_expression"}:
                                init = next((c for c in val.children if c.type == "initializer_expression"), None)
                                got = False
                                if init is not None:
                                    for a in init.children:
                                        if a.type == "assignment_expression" and node_text(a.child_by_field_name("left"), self.src) == name:
                                            l, d = self.values(a.child_by_field_name("right"), depth - 1)
                                            lits |= l
                                            dyn = dyn or d
                                            got = True
                                ct = val.child_by_field_name("type")
                                if not got and ct is not None:
                                    for c in self.ta.classes_by_name.get(type_core(node_text(ct, self.src)), []):
                                        l, d = self._class_member(expr, name, depth, cls=c)
                                        lits |= l
                                        dyn = dyn or d
                                        got = True
                                hit = hit or got
                    elif n.type == "assignment_expression":
                        left = n.child_by_field_name("left")
                        if left is not None and node_text(left, self.src) == rt + "." + name:
                            l, d = self.values(n.child_by_field_name("right"), depth - 1)
                            lits |= l
                            dyn = dyn or d
                            hit = True
                if hit:
                    return lits, dyn
        return set(), True

    def _call(self, inv, depth: int):
        recv, name = invocation_name(inv, self.src)
        callees = self.ta._local_callees(inv)
        if callees:
            lits, dyn = set(), False
            for m in callees:
                body = m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)
                if body is None:
                    dyn = True
                    continue
                if body.type == "arrow_expression_clause":
                    rets = [next((c for c in body.children if c.is_named), None)]
                else:
                    rets = [next((c for c in r.children if c.is_named), None) for r in iter_nodes(body) if r.type == "return_statement"]
                if not rets:
                    dyn = True
                for r in rets:
                    l, d = self.values(r, depth - 1)
                    lits |= l
                    dyn = dyn or d
            return lits, dyn
        if name in {"Concat", "Join"} and recv.split(".")[-1] in {"string", "String"}:
            return self._concat(call_arguments(inv)[1:] if name == "Join" else call_arguments(inv), depth)
        if name in self.PASS:
            fn = inv.child_by_field_name("function")
            args = call_arguments(inv)
            if recv.split(".")[-1] in {"Encoding", "UTF8", "ASCII", "Convert", "string", "String", "Unicode"} or (
                    fn is not None and fn.type == "member_access_expression" and name in {"Trim", "ToString", "ToLower", "ToUpper", "Replace",
                                                                                          "Substring", "TrimEnd", "TrimStart", "Normalize",
                                                                                          "ToLowerInvariant", "ToUpperInvariant"}):
                if recv.split(".")[-1] in {"Encoding", "UTF8", "ASCII", "Convert", "string", "String", "Unicode"} and args:
                    return self.values(args[0] if name != "Format" else (args[0]), depth - 1)
                return self.values(fn.child_by_field_name("expression"), depth - 1)
        return set(), True


SECRET_PROPS = {"Password", "Pwd", "ClientSecret", "SecretKey", "AccessKey", "SharedAccessKey"}
SECRET_HOLDER_RE = re.compile(r"(?:ConnectionStringBuilder|NetworkCredential|PasswordCredential|ClientCredential|ClientSecretCredential|"
                              r"SmtpCredentials|BasicAWSCredentials|ConfidentialClientApplicationOptions)$")


def _sink_secrets(node, src: bytes, ta=None):
    """[(secret expression, description)] for a credential API call at `node`."""
    out = []
    if node.type == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        lname = node_text(left, src).split(".")[-1] if left is not None else ""
        if lname in SECRET_PROPS and right is not None:
            holder = None
            if node.parent is not None and node.parent.type == "initializer_expression" and node.parent.parent is not None:
                ct = node.parent.parent.child_by_field_name("type")
                holder = type_core(node_text(ct, src)) if ct is not None else None
            elif left.type == "member_access_expression" and ta is not None:
                tn = ta.expr_type(left.child_by_field_name("expression"), node)
                holder = type_core(tn) if tn else None
            if holder and SECRET_HOLDER_RE.search(holder):
                out.append((right, f"{holder}.{lname}"))
        return out
    if node.type == "object_creation_expression":
        ct = node.child_by_field_name("type")
        tn = type_core(node_text(ct, src)) if ct is not None else ""
        args = call_arguments(node)
        if tn in CRED_CTORS and len(args) > CRED_CTORS[tn]:
            if tn in {"X509Certificate2", "X509Certificate"} and len(args) < 2:
                return out
            out.append((args[CRED_CTORS[tn]], f"new {tn}"))
        elif tn == "AuthenticationHeaderValue" and len(args) >= 2:
            scheme = _unwrap(args[0])
            if scheme is not None and scheme.type in STRING_NODES and node_text(scheme, src).strip('@$"').lower() in HEADER_SCHEMES:
                out.append((args[1], f"{node_text(scheme, src).strip('@$' + chr(34))} authorization header"))
    elif node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in CRED_METHODS and len(args) > CRED_METHODS[name] and name not in {"Bind", "Authenticate", "LoginAsync"}:
            out.append((args[CRED_METHODS[name]], f"{name}()"))
        elif name in {"Add", "TryAddWithoutValidation", "Append", "SetHeader", "AddHeader"} and len(args) >= 2:
            k = _unwrap(args[0])
            if k is not None and k.type in STRING_NODES and node_text(k, src).strip('@"').lower() in {"authorization", "x-api-key", "api-key", "apikey"}:
                out.append((args[1], "authorization header"))
        elif name in {"Bind", "Authenticate", "LoginAsync", "SignIn", "Connect", "Login"} and len(args) >= 2 and recv.split(".")[-1].lower().endswith(
                ("ldap", "ldapconnection", "ftp", "client", "connection", "session")) and name in {"Bind", "Login", "LoginAsync"}:
            out.append((args[1], f"{name}()"))
    return out


def rule_credential_flow(node, src: bytes, ctx: dict, out: list, in_test) -> None:
    sinks = _sink_secrets(node, src, ctx.get("taint"))
    if not sinks:
        return
    ta = ctx.get("taint")
    if ta is None or in_test(node, src):
        return
    res = ctx.get("_literal_resolver")
    if res is None:
        res = ctx["_literal_resolver"] = LiteralResolver(ta, src)
    for expr, label in sinks:
        e = _unwrap(expr)
        if e is None:
            continue
        lits, dyn = res.values(e)
        # header values: "Bearer <literal>" / "Basic <literal>" carry the scheme in the literal itself
        real = [l for l in lits if not _placeholder(re.sub(r"(?i)^(?:bearer|basic|token)\s+", "", l))]
        if not real:
            continue
        sev = "low" if dyn else "high"
        out.append(make_finding(
            "HARDCODED_SECRET", line_of(node), severity=sev, confidence=0.6 if dyn else 0.85,
            source=f"literal secret reaches {label} (value redacted)" + (" as one of several possible values" if dyn else ""),
            guard="credential embedded in source instead of configuration / secret store",
            sink="source code / build artifacts",
            reason=("Anyone with read access to the repository or a decompiled binary obtains this credential; it cannot be "
                    "rotated without a code change. Load it from Key Vault / user-secrets / environment configuration.")))
