"""csharp-security, injection & data-handling rules: LDAP_INJ, XPATH_INJ, REGEX_INJECTION, INSECURE_COOKIE,
LOG_SENSITIVE_DATA, JWT_HTTPS_METADATA_DISABLED, EXCEPTION_DETAILS_IN_RESPONSE."""
import re

from ... import redos
from .common import (
    STRING_NODES, TaintAnalyzer, call_arguments, declared_type_names, enclosing, enclosing_member_name, invocation_name, iter_nodes, line_of,
    flag_default, make_finding, node_text, resolve_values, short, stored_taint, type_core,
)

RULE_SEVERITY = {
    "LDAP_INJ": "high",
    "XPATH_INJ": "high",
    "REGEX_INJECTION": "medium",
    "INSECURE_COOKIE": "medium",
    "LOG_SENSITIVE_DATA": "medium",
    "JWT_HTTPS_METADATA_DISABLED": "medium",
    "EXCEPTION_DETAILS_IN_RESPONSE": "medium",  # low when only .Message is returned
}

XPATH_METHODS = {"SelectNodes", "SelectSingleNode", "Evaluate", "Compile", "Select", "XPathSelectElement",
                 "XPathSelectElements", "XPathEvaluate"}
REGEX_STATIC = {"IsMatch", "Match", "Matches", "Replace", "Split", "Count", "EnumerateMatches"}
LOG_METHODS = {"LogTrace", "LogDebug", "LogInformation", "LogWarning", "LogError", "LogCritical", "Log",
               "Information", "Warning", "Error", "Debug", "Verbose", "Fatal", "Info", "Warn", "Trace"}
SENSITIVE_NAME_RE = re.compile(
    r"(?i)^(?:.*_)?(?:password|passwd|pwd|secret|client_?secret|api_?key|access_?token|refresh_?token|id_?token|"
    r"bearer|token|private_?key|connection_?string|conn_?str|otp|pin|card_?(?:number|num|no)|credit_?card(?:_?number)?|"
    r"cvv2?|cvc2?|authorization(?:_?header|_?value)?|session_?(?:key|token)|ssn)$")
NOT_SENSITIVE_RE = re.compile(r"(?i)id$|count|length|type|expir|name$|url$|uri$|(?<!uthorization)header|provider|validator|handler|"
                              r"service|options|lifetime|cancellation|hash$|policy|kind|status|source|endpoint|path")
MASK_METHOD_RE = re.compile(r"(?i)^(?:substring|mask|redact|hash|truncate|take|left|first|prefix|fingerprint|"
                            r"obfuscate|anonymi[sz]e|computehash|hashdata)")
AUTH_COOKIE_CONTEXT_RE =re.compile(r"(?i)auth|session|token|jwt|refresh|identity|login|sid\b")


def _taint(node, ctx, expr):
    taint: TaintAnalyzer = ctx["taint"]
    scope = taint.scope_of(node)
    if scope is None or expr is None:
        return None
    return taint.expr_taint(expr, taint.tainted(scope))


LDAP_SEARCH_TYPES = {"DirectorySearcher", "SearchRequest"}


def _is_ldap_search_var(node, name: str, src: bytes) -> bool:
    """`name` is a local/parameter of a directory-search type (declared type or `new DirectorySearcher(...)`)."""
    scope = enclosing(node, {"method_declaration", "local_function_statement", "constructor_declaration",
                             "lambda_expression"})
    for d in iter_nodes(scope if scope is not None else node):
        if d.type == "variable_declarator":
            dn = d.child_by_field_name("name")
            decl = d.parent
            tnode = decl.child_by_field_name("type") if decl is not None and decl.type == "variable_declaration" else None
            ttxt = node_text(tnode, src) if tnode is not None else ""
            itxt = node_text(d, src)  # `s = new DirectorySearcher(root)`
        elif d.type == "parameter":
            dn = d.child_by_field_name("name")
            ttxt = node_text(d.child_by_field_name("type"), src) if d.child_by_field_name("type") is not None else ""
            itxt = ""
        else:
            continue
        if dn is not None and node_text(dn, src) == name and re.search(
                r"\b(?:" + "|".join(LDAP_SEARCH_TYPES) + r")\b", ttxt + " " + itxt):
            return True
    return False


def rule_ldap(node, src: bytes, ctx: dict, out: list):
    expr = None
    if node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        if left is not None and left.type == "member_access_expression":
            lname = node_text(left.child_by_field_name("name"), src)
            recv_raw = node_text(left.child_by_field_name("expression"), src)
            recv = recv_raw.lower()
            if lname == "Filter" and (any(k in recv for k in ("search", "ds", "ldap", "query"))
                                      or _is_ldap_search_var(node, recv_raw, src)):
                expr = node.child_by_field_name("right")
            elif lname == "Path" and re.fullmatch(r"\w+", recv_raw) and any(
                    re.search(r"DirectoryEntry", t) for t in declared_type_names(node, recv_raw, src)):
                expr = node.child_by_field_name("right")  # DirectoryEntry.Path = "LDAP://CN=" + name
        elif left is not None and node_text(left, src) == "Filter" and node.parent is not None \
                and node.parent.type == "initializer_expression":
            creation = node.parent.parent
            ctype = creation.child_by_field_name("type") if creation is not None else None
            if ctype is not None and node_text(ctype, src).split(".")[-1] in {"DirectorySearcher", "SearchRequest"}:
                expr = node.child_by_field_name("right")
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        args = call_arguments(node)
        if tname == "DirectorySearcher" and args:
            expr = args[1] if len(args) >= 2 else args[0]
        elif tname == "SearchRequest" and len(args) >= 2:
            expr = args[1]
        elif tname == "DirectoryEntry" and args:
            expr = args[0]  # new DirectoryEntry("LDAP://CN=" + name): the distinguished name is the path
    ta = ctx.get("taint")
    saved_kind = ta.sink_kind if ta is not None else None
    if ta is not None:
        ta.sink_kind = "ldap"
    try:
        origin = _taint(node, ctx, expr)
    finally:
        if ta is not None:
            ta.sink_kind = saved_kind
    stored = False
    if not origin:  # second order: a value read back from the database (low)
        origin = stored_taint(ctx, node, expr)
        stored = bool(origin)
    if origin:
        out.append(make_finding(
            "LDAP_INJ", line_of(node), severity="low" if stored else RULE_SEVERITY["LDAP_INJ"],
            confidence=0.5 if stored else 1.0,
            source=origin, guard="LDAP filter built from request data without escaping (RFC 4515)",
            sink="directory search filter",
            reason=("Characters like *, (, ) and \\ in the value rewrite the filter, letting an attacker enumerate "
                    "or match arbitrary directory objects (auth bypass in LDAP logins). Escape the value."),
        ))


def _is_navigator(node, recv: str, src: bytes) -> bool:
    """`nav.Matches(xpath)`: nav is an XPathNavigator (declared, or built by CreateNavigator()); not Regex.Matches."""
    if not re.fullmatch(r"\w+", recv or ""):
        return False
    return any(re.search(r"\bXPathNavigator\b|\bCreateNavigator\s*\(", t) for t in declared_type_names(node, recv, src))


def rule_xpath(node, src: bytes, ctx: dict, out: list):
    if node.type != "invocation_expression":
        return
    recv, name = invocation_name(node, src)
    if name not in XPATH_METHODS and not (name == "Matches" and _is_navigator(node, recv, src)):
        return
    args = call_arguments(node)
    if not args or args[0].type not in {"interpolated_string_expression", "binary_expression", "identifier",
                                        "invocation_expression"}:
        return
    origin = _taint(node, ctx, args[0])
    stored = False
    if not origin:  # second order: a value read back from the database (low)
        origin = stored_taint(ctx, node, args[0])
        stored = bool(origin)
    if origin:
        out.append(make_finding(
            "XPATH_INJ", line_of(node), severity="low" if stored else RULE_SEVERITY["XPATH_INJ"],
            confidence=0.5 if stored else 1.0,
            source=origin, guard="XPath expression built from request data (no XsltArgumentList/variables)",
            sink=f"XPath query ({name})",
            reason=("Quotes in the value change the XPath predicate ('or 1=1'), exposing or matching nodes the "
                    "caller should not see. Use parameterized XPath (variables) or strict allowlists."),
        ))


def _is_pattern_probe(node, src: bytes) -> bool:
    """`try { Regex.IsMatch("sample", pattern); } catch (ArgumentException) { ... }`: the pattern is only being
    validated against a constant sample, the idiom for rejecting a malformed setting."""
    args = call_arguments(node)
    if not args or args[0].type not in STRING_NODES:
        return False
    t = enclosing(node, {"try_statement"})
    return t is not None and any(
        c.type == "catch_clause" and re.search(r"ArgumentException|RegexParseException", node_text(c, src).split("{")[0])
        for c in t.children)


def rule_regex(node, src: bytes, ctx: dict, out: list):
    pattern, label = None, None
    if node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is not None and node_text(ctype, src).split(".")[-1] == "Regex":
            args = call_arguments(node)
            pattern, label = (args[0] if args else None), "new Regex"
    elif node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        if recv.split(".")[-1] == "Regex" and name in REGEX_STATIC:
            args = call_arguments(node)
            pattern, label = (args[1] if len(args) >= 2 else None), f"Regex.{name}"
    ta = ctx.get("taint")
    saved = ta.sink_kind if ta is not None else None
    if ta is not None:
        ta.sink_kind = "regex"
    try:
        origin = _taint(node, ctx, pattern)
    finally:
        if ta is not None:
            ta.sink_kind = saved
    if origin and node.type == "invocation_expression" and _is_pattern_probe(node, src):
        return
    if origin:
        ntxt = node_text(node, src)
        nargs = len(call_arguments(node))
        has_timeout = "TimeSpan" in ntxt or "MatchTimeout" in ntxt or (
            nargs >= 3 if node.type == "object_creation_expression" else nargs >= 4)
        bounded = has_timeout or "NonBacktracking" in ntxt
        # A timeout or the non-backtracking engine removes the CPU-exhaustion half; unescaped input can still change what
        # matches, so the finding stays, as low.
        out.append(make_finding(
            "REGEX_INJECTION", line_of(node), severity="low" if bounded else RULE_SEVERITY["REGEX_INJECTION"],
            source=origin,
            guard="request data used as a regex pattern without Regex.Escape"
                  + ("" if has_timeout else " and without a match timeout"),
            sink=f"regular expression engine ({label})",
            reason=("The caller controls the pattern: catastrophic backtracking (ReDoS) can pin CPU, and "
                    "metacharacters change what is matched. Use Regex.Escape and a match timeout."),
        ))


CSRF_COOKIE_RE = re.compile(r"(?i)csrf|xsrf|antiforgery")


def rule_cookie(node, src: bytes, ctx: dict, out: list):
    if node.type != "assignment_expression":
        return
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return
    lname = node_text(left, src).split(".")[-1].strip()
    rtxt = node_text(right, src).replace(" ", "")
    by_default = False
    if right.type in {"identifier", "conditional_expression", "parenthesized_expression"} and lname in {"Secure", "HttpOnly"}:
        vals = [node_text(v, src).strip() for v in resolve_values(right, src)]
        if "false" in vals:  # `var s = false; o.Secure = s;` (the last assignment before the use decides)
            rtxt = "false"
    if lname == "SecurePolicy" and rtxt.endswith("CookieSecurePolicy.None"):
        lname = "Secure"  # CookieSecurePolicy.None sends the cookie over plain HTTP too
    elif lname not in {"Secure", "HttpOnly"}:
        return
    elif rtxt != "false":
        # `options.Secure = _settings.SecureOnly`: a switch declared in this file whose default is off
        if right.type not in {"member_access_expression", "identifier"} or flag_default(right, src, ctx.get('taint')) is not False:
            return
        by_default = True
    holder = enclosing(node, {"object_creation_expression"})
    htype = holder.child_by_field_name("type") if holder is not None else None
    htxt = node_text(htype, src).split(".")[-1] if htype is not None else ""
    recv = node_text(left, src).lower()
    scope = enclosing(node, {"lambda_expression", "method_declaration", "local_function_statement",
                             "constructor_declaration"})
    scope_txt = node_text(scope, src) if scope is not None else ""
    root = node_text(left, src).split(".")[0].strip()
    var_is_options = bool(re.search(rf"\b(?:CookieOptions|CookieBuilder|HttpCookie)\s+{re.escape(root)}\b", scope_txt)) or \
        bool(re.search(rf"\b{re.escape(root)}\s*=\s*new\s+(?:CookieOptions|CookieBuilder|HttpCookie)\b", scope_txt))
    if htxt not in {"CookieOptions", "CookieBuilder", "HttpCookie", "Cookie"} and "cookie" not in recv and \
            not var_is_options:
        return
    call = enclosing(node, {"invocation_expression"}) if holder is not None else None
    stmt = enclosing(node, {"expression_statement", "local_declaration_statement", "lambda_expression",
                            "method_declaration"})
    # Cookie options set on a variable or in an AddCookie(...) lambda: the cookie name is on another line,
    # so read the whole function.
    wide = scope_txt if (holder is None and scope is not None) else ""
    context = " ".join(filter(None, [enclosing_member_name(node, src), node_text(stmt, src) if stmt is not None else "",
                                     node_text(call, src) if call is not None else "", wide]))
    if lname == "HttpOnly" and (CSRF_COOKIE_RE.search(context) or not AUTH_COOKIE_CONTEXT_RE.search(context)):
        return  # e.g. CSRF/preferences cookies intentionally readable by JS
    from .security_web import _overridden
    if not by_default and _overridden(node, ctx, src, lambda r: node_text(r, src).strip() == "true", lname):
        return  # the factory turns the flag on before the options are used
    out.append(make_finding(
        "INSECURE_COOKIE", line_of(node), severity=RULE_SEVERITY["INSECURE_COOKIE"],
        source=(f"cookie option {lname} = {node_text(right, src).strip()} (setting is off by default)" if by_default
                else f"cookie option {lname} = false"),
        guard=("cookie sent over plain HTTP" if lname == "Secure" else "auth/session cookie readable from JavaScript"),
        sink="browser cookie",
        reason=("Secure=false lets the cookie leak over HTTP to network attackers; HttpOnly=false on an auth "
                "cookie lets any XSS steal the session."),
    ))


SECURE_SET_RE = re.compile(r"\bSecure\w*\s*=|CookieSecurePolicy\.Always|UseCookiePolicy|\bSecure\s*:")


def rule_cookie_default(node, src: bytes, ctx: dict, out: list):
    """`Response.Cookies.Append(name, value, options)` for a session / auth cookie where the file never turns `Secure`
    on anywhere (no assignment, no initializer entry, no cookie policy): the option defaults to off."""
    if node.type != "invocation_expression":
        return
    recv, name = invocation_name(node, src)
    args = call_arguments(node)
    if name not in {"Append", "Set"} or len(args) < 3 or not recv.endswith("Cookies"):
        return
    text = ctx.setdefault("_src_text", src.decode("utf-8", errors="ignore"))
    if SECURE_SET_RE.search(text) or "CookieOptions" not in text:
        return
    arg0 = node_text(args[0], src).strip()
    name_txt = arg0
    if args[0].type == "identifier":
        m = re.search(rf'\b{re.escape(arg0)}\s*=\s*"([^"]*)"', text)
        name_txt += " " + (m.group(1) if m else "")
    if not AUTH_COOKIE_CONTEXT_RE.search(name_txt):
        return
    opt = args[2]
    if opt.type == "argument":
        kids = [c for c in opt.children if c.is_named]
        opt = kids[-1] if kids else opt
    if opt.type == "object_creation_expression":
        made = [opt]
    else:
        made = [v for v in resolve_values(opt, src)]
        made = [v for v in made if v is not opt or v.type == "object_creation_expression"]
        if not made:
            made = [opt]
    taint = ctx.get("taint")
    # Options written out right next to the call are judged by the attribute rules (SameSite / lifetime / ...);
    # this rule is for options that arrive from another function, where no local code shows the attributes.
    scope = enclosing(node, {"method_declaration", "local_function_statement", "lambda_expression", "constructor_declaration"})
    if all(v.type == "object_creation_expression" or enclosing(v, {"method_declaration", "local_function_statement",
           "lambda_expression", "constructor_declaration"}) is scope for v in made) and not any(
            v.type == "invocation_expression" for v in made):
        return
    for v in made:
        # a value that is a call to a same-file helper returning options, or a local built from `new CookieOptions`
        if v.type == "object_creation_expression" and "CookieOptions" in node_text(v.child_by_field_name("type"), src):
            break
        if v.type == "invocation_expression" and taint is not None and any(
                "CookieOptions" in node_text(m, src) for m in taint._local_callees(v)):
            break
        if v.type == "identifier" and re.search(rf"\bCookieOptions\s+{re.escape(node_text(v, src))}\b", text):
            break
    else:
        return
    out.append(make_finding(
        "INSECURE_COOKIE", line_of(node), severity=RULE_SEVERITY["INSECURE_COOKIE"],
        source="cookie options never set Secure anywhere in this file (the option defaults to off)",
        guard="cookie sent over plain HTTP", sink="browser cookie",
        reason="A session / auth cookie written without Secure can leak over HTTP to network attackers; set "
               "Secure = true on the options or enforce it with a cookie policy."))


def _sensitive_idents(expr, src: bytes) -> list[str]:
    hits = []
    for n in iter_nodes(expr):
        if n.type == "identifier":
            parent = n.parent
            # member access: judge the last segment only (user.Password, not user)
            if parent is not None and parent.type == "member_access_expression" and (parent.child_by_field_name("expression") or parent).id == n.id:
                continue
            name = node_text(n, src).lstrip("_@")
            if SENSITIVE_NAME_RE.match(name) and not NOT_SENSITIVE_RE.search(name) and not _is_masked(n, expr, src):
                hits.append(name)
    return hits


CALL_PREFIX_RE = re.compile(r"(?i)^(?:get|read|load|fetch|retrieve|decrypt|find)_?")
PRIVATE_NAME_RE = re.compile(r"(?i)^(?:telephone|phone|phone_?number|postcode|post_?code|postal_?code|zip_?code|ssn|"
                             r"social_?security_?number|date_?of_?birth|birth_?date|credit_?card\w*|card_?number|iban)$")
PASSWORD_BOX_RE = re.compile(r"(\w+)\s*\.\s*(?:PasswordChar|UseSystemPasswordChar)\s*=|(\w+)\s*\.\s*TextMode\s*=\s*"
                             r"(?:\w+\.)*TextBoxMode\.Password")
TEXT_MEMBERS = {"Text", "Value"}


def _password_boxes(ctx: dict, src: bytes) -> set[str]:
    """Names of TextBox controls that are switched to password entry anywhere in the file."""
    if "_pwd_boxes" not in ctx:
        txt = src.decode("utf-8", errors="ignore")
        ctx["_pwd_boxes"] = {g for m in PASSWORD_BOX_RE.finditer(txt) for g in m.groups() if g}
    return ctx["_pwd_boxes"]


def _sensitive_calls_and_controls(expr, src: bytes, ctx: dict) -> tuple[list[str], list[str]]:
    """Secrets / personal data that arrive through a getter call (`GetPassword()`) or a control's text
    (`passwordBox.Text`, a TextBox switched to password entry). Same masking rules as plain identifiers."""
    secret, private = [], []
    for n in iter_nodes(expr):
        label = None
        if n.type == "invocation_expression":
            fn = n.child_by_field_name("function")
            _, mname = invocation_name(n, src)
            if fn is None or not CALL_PREFIX_RE.match(mname or ""):
                continue
            rem = CALL_PREFIX_RE.sub("", mname)
            if SENSITIVE_NAME_RE.match(rem) and not NOT_SENSITIVE_RE.search(rem):
                label = (f"{mname}()", True)
            elif PRIVATE_NAME_RE.match(rem):
                label = (f"{mname}()", False)
        elif n.type == "member_access_expression":
            nm, rc = n.child_by_field_name("name"), n.child_by_field_name("expression")
            if nm is None or rc is None or rc.type != "identifier" or node_text(nm, src) not in TEXT_MEMBERS:
                continue
            rname = node_text(rc, src).lstrip("_@")
            if rname in _password_boxes(ctx, src) or (
                    SENSITIVE_NAME_RE.match(rname) and not NOT_SENSITIVE_RE.search(rname)):
                label = (f"{rname}.{node_text(nm, src)}", True)
            elif PRIVATE_NAME_RE.match(rname):
                label = (f"{rname}.{node_text(nm, src)}", False)
        if label and not _is_masked(n, expr, src):
            (secret if label[1] else private).append(label[0])
    return secret, private


def _is_masked(ident, root, src: bytes) -> bool:
    """True if the value is truncated/masked before logging (apiKey[..8], Substring, Mask(...), Hash(...))."""
    curr = ident.parent
    while curr is not None and curr is not root.parent:
        if curr.type == "element_access_expression":
            return True
        if curr.type == "invocation_expression":
            _, name = invocation_name(curr, src)
            if MASK_METHOD_RE.match(name):
                return True
        curr = curr.parent
    return False


SERIALIZE_CALLS = {"Serialize", "SerializeObject", "ToJson", "SerializeToUtf8Bytes"}
SECRET_TAG = "secret value"
TEXT_PASS_CALLS = {"ToString", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToUpper", "ToLowerInvariant", "ToUpperInvariant",
                   "Replace", "Concat", "Format", "Join", "Append", "AppendLine", "AppendFormat", "ToArray", "Normalize",
                   "PadLeft", "PadRight", "Insert", "Clone", "ToCharArray"}
NON_SECRET_MEMBERS = {"Length", "Count", "HasValue", "IsEmpty", "Capacity"}


MASKING_NAME_RE = re.compile(r"(?i)redact|mask|sanit|hash|obfusc|anonym|scrub|protect|encrypt|censor")


class SecretTaint(TaintAnalyzer):
    """Taint engine whose only source is a value named like a secret (`req.Password`, `apiKey`). It follows locals,
    builders, interpolation, collections and same-file helpers, so `var c = req.Password; log(c)` is still the secret.
    Masking / hashing / any other call ends the flow."""

    def expr_taint(self, expr, taint):
        t = expr.type
        if t == "identifier" and expr.parent is not None and expr.parent.type == "with_initializer" and expr.parent.children[0].id == expr.id:
            return None  # the member being set in `x with { Password = ... }` is a name, not a value
        if t in {"identifier", "member_access_expression"}:
            nm = expr.child_by_field_name("name") if t == "member_access_expression" else expr
            last = node_text(nm, self.src).lstrip("_@") if nm is not None else ""
            if SENSITIVE_NAME_RE.match(last) and not NOT_SENSITIVE_RE.search(last) and last not in NON_SECRET_MEMBERS and not (
                    t == "member_access_expression" and NOT_SENSITIVE_RE.search(node_text(expr, self.src))):
                return f"{SECRET_TAG} '{short(node_text(expr, self.src), 40)}'"
            if t == "member_access_expression":
                coll = self._whole_header_collection(expr)
                if coll:
                    return f"{SECRET_TAG} '{coll}'"
                inner = expr.child_by_field_name("expression")
                held = self.expr_taint(inner, taint) if inner is not None else None
                if held and "all incoming headers" in held:
                    return held  # an entry of the header collection (`header.Key` / `header.Value` of a foreach over it)
                return None  # a member is a secret by its own name; `holder.Code` of an object that also holds one is not
        elif t == "invocation_expression":
            _, name = invocation_name(expr, self.src)
            local = bool(self._local_callees(expr)) and not MASK_METHOD_RE.match(name or "") and not MASKING_NAME_RE.search(name or "")
            if not local and (name not in TEXT_PASS_CALLS or MASK_METHOD_RE.match(name or "")):
                return None  # a same-file helper is followed into its body (a masking helper by name is not)
        elif t == "element_access_expression" and any(c.type in {"range_expression", "binary_expression"}
                                                      for c in iter_nodes(expr) if c is not expr):
            return None  # key[..8]
        hit = super().expr_taint(expr, taint)
        return hit if hit and SECRET_TAG in hit else None


def _whole_header_collection(self, expr):
    """`request.Headers` / `request.Cookies` of a typed incoming request, used as a whole (not one named header): the
    collection carries Authorization and Cookie values."""
    nm = expr.child_by_field_name("name")
    recv = expr.child_by_field_name("expression")
    if nm is None or recv is None or node_text(nm, self.src) not in {"Headers", "Cookies"}:
        return None
    par = expr.parent
    if par is not None and par.type in {"element_access_expression", "member_access_expression", "conditional_access_expression"}:
        return None  # one header / a member of the collection
    if par is not None and par.type == "invocation_expression":
        return None
    tn = self.expr_type(recv, expr)
    if tn and type_core(tn) in INCOMING_REQUEST_TYPES:
        return f"{node_text(expr, self.src)} (all incoming headers, including Authorization and Cookie)"
    return None


SecretTaint._whole_header_collection = _whole_header_collection
INCOMING_REQUEST_TYPES = {"HttpRequest", "HttpRequestBase", "HttpRequestData", "HttpRequestMessage", "HttpListenerRequest"}


def _sensitive_members(ta, tname: str, src: bytes) -> list[str]:
    """Members of an in-file class / record (inherited ones too) whose name says secret."""
    found = []
    for c in ta.classes_for_type(tname):
        for cc in ta._class_chain(c):
            for m in ta.members.get(cc.id, {}):
                bare = m.lstrip("_@")
                if SENSITIVE_NAME_RE.match(bare) and not NOT_SENSITIVE_RE.search(bare):
                    found.append(m)
    return found


def _rewrites_secret(node, src: bytes) -> bool:
    """The code builds an object (initializer, `with`) or assigns a member whose name says secret with something other
    than the same member of another object: that is a redaction, a copy that keeps the secret is not."""
    for n in iter_nodes(node):
        left = right = None
        if n.type == "assignment_expression":
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        elif n.type == "with_initializer":
            kids = [c for c in n.children if c.is_named]
            left, right = (kids[0], kids[-1]) if len(kids) >= 2 else (None, None)
        if left is None or right is None:
            continue
        lname = node_text(left, src).split(".")[-1].lstrip("_@")
        if not (SENSITIVE_NAME_RE.match(lname) and not NOT_SENSITIVE_RE.search(lname)):
            continue
        if right.type == "member_access_expression" and node_text(right, src).split(".")[-1].lstrip("_@") == lname:
            continue  # Password = other.Password keeps the secret
        if right.type == "identifier" and node_text(right, src).lstrip("_@") == lname:
            continue
        return True
    return False


def _rebuilt(ta, ident, src: bytes) -> bool:
    """The local was produced by a same-file helper or a `with` copy that redacts a secret member (or whose name
    says it masks). A helper that only copies, wraps or returns the object leaves the secret in place."""
    scope = ta.scope_of(ident)
    name = node_text(ident, src)
    for d in iter_nodes(scope) if scope is not None else ():
        if d.type == "variable_declarator" and any(c.type == "identifier" and node_text(c, src) == name for c in d.children):
            for v in iter_nodes(d):
                if v.type == "with_expression" and _rewrites_secret(v, src):
                    return True
                if v.type == "invocation_expression":
                    callees = ta._local_callees(v)
                    if callees and (MASKING_NAME_RE.search(invocation_name(v, src)[1] or "") or any(
                            _rewrites_secret(m, src) for m in callees)):
                        return True
    return False


def _object_types(ta, expr, src: bytes) -> list[str]:
    """In-file types a logged value can have: its declared type, or for an `object` parameter the types the
    same-file callers pass in (callers that hand over a rebuilt / redacted value do not count)."""
    if expr.type not in {"identifier", "member_access_expression"}:
        return []
    tn = ta.expr_type(expr, expr)
    if expr.type == "identifier" and _rebuilt(ta, expr, src):
        return []
    if tn and tn not in {"object", "dynamic"}:
        return [tn]
    method = enclosing(expr, {"method_declaration", "local_function_statement"})
    if expr.type != "identifier" or method is None:
        return []
    ps = ta._params(method)
    names = [node_text(p.child_by_field_name("name"), src) for p in ps if p.child_by_field_name("name") is not None]
    if node_text(expr, src) not in names:
        return []
    idx = names.index(node_text(expr, src))
    types: list[str] = []
    for inv in iter_nodes(ta.root):
        if inv.type != "invocation_expression" or method not in ta._local_callees(inv):
            continue
        args = call_arguments(inv)
        if idx < len(args) and args[idx].type in {"identifier", "member_access_expression"}:
            a = args[idx]
            t2 = ta.expr_type(a, a)
            if t2 and not (a.type == "identifier" and _rebuilt(ta, a, src)):
                types.append(t2)
    return types


def _logged_secret_members(ta, node, src: bytes) -> list[str]:
    """`Log.Information("{@Payload}", payload)`: an object logged whole writes all its members, so a password
    member of its in-file type ends up in the log. Destructuring (`{@x}`), a positional record's ToString and
    serializing the object count; plain classes logged with `{x}` print only the type name."""
    args = call_arguments(node)
    template = next((node_text(a, src) for a in args if a.type in STRING_NODES), "")
    destructure = "{@" in template
    found: list[str] = []
    for a in args:
        target = a
        serialized = False
        if a.type == "invocation_expression" and invocation_name(a, src)[1] in SERIALIZE_CALLS:
            inner = call_arguments(a)
            if inner:
                target, serialized = inner[0], True
        for tn in _object_types(ta, target, src):
            is_record = any(c.type == "record_declaration" for c in ta.classes_for_type(tn))
            if destructure or serialized or is_record:
                found += [f"{tn}.{m}" for m in _sensitive_members(ta, tn, src)]
    return found


def _logged_secret_flow(ctx: dict, node, src: bytes) -> list[str]:
    """A secret that reached the log call through a local, a string built in steps or a same-file helper."""
    st = ctx.get("_secret_taint")
    if st is None:
        st = ctx["_secret_taint"] = SecretTaint(ctx["taint"].root, src)
    scope = st.scope_of(node)
    if scope is None:
        return []
    state = st.tainted(scope)
    found = []
    for a in call_arguments(node):
        if a.type in STRING_NODES and a.type != "interpolated_string_expression":
            continue
        o = st.expr_taint(a, state)
        if o:
            found.append(o.removeprefix(SECRET_TAG + " ").strip("'"))
    return found


DESTRUCTURE_CONTROL_RE = re.compile(r"IDestructuringPolicy|\.Destructure\s*\.\s*(?:With|ByTransforming|ByTransformingWhere)|\[NotLogged\]|\[LogMasked")


def rule_log_sensitive(node, src: bytes, ctx: dict, out: list):
    if node.type != "invocation_expression":
        return
    recv, name = invocation_name(node, src)
    if name not in LOG_METHODS or not re.search(r"(?i)log", recv or "log"):
        return
    names, private = [], []
    for a in call_arguments(node):
        if a.type in {"string_literal", "verbatim_string_literal", "raw_string_literal"}:
            continue
        names += _sensitive_idents(a, src)
        s, p = _sensitive_calls_and_controls(a, src, ctx)
        names += s
        private += p
    hedged = False
    if not names and ctx.get("taint") is not None and not ctx["taint"]._local_callees(node):
        names = _logged_secret_members(ctx["taint"], node, src)
        if names and DESTRUCTURE_CONTROL_RE.search(ctx.setdefault("_src_text", src.decode("utf-8", errors="ignore"))):
            hedged = True  # the file configures how members are logged; nothing proves it masks this one
        if not names:
            names = _logged_secret_flow(ctx, node, src)  # a same-file helper that is only named like a logger is not one
    if names or private:
        out.append(make_finding(
            "LOG_SENSITIVE_DATA", line_of(node), severity=RULE_SEVERITY["LOG_SENSITIVE_DATA"] if names and not hedged else "low",
            confidence=1.0 if names else 0.5,
            source=f"logged value(s): {', '.join(sorted(set(names or private)))}",
            guard="secret value passed to the logger without masking" if names
            else "personal data (phone, postcode, SSN, card number) passed to the logger",
            sink=f"application logs ({name})",
            reason=("Logs are copied to consoles, files and third-party sinks with weak access control; secrets "
                    "written there are effectively disclosed. Log a masked value or an identifier instead."),
        ))


def rule_jwt_https(node, src: bytes, ctx: dict, out: list):
    if node.type != "assignment_expression":
        return
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return
    if node_text(left, src).split(".")[-1].strip() == "RequireHttpsMetadata" and node_text(right, src).strip() == "false":
        cond = enclosing(node, {"if_statement", "conditional_expression"})
        if cond is not None and re.search(r"(?i)IsDevelopment|Environment", node_text(cond, src)):
            return  # dev-only switch
        out.append(make_finding(
            "JWT_HTTPS_METADATA_DISABLED", line_of(node), severity=RULE_SEVERITY["JWT_HTTPS_METADATA_DISABLED"],
            source="JwtBearer/OpenIdConnect option RequireHttpsMetadata = false",
            guard="signing keys / discovery document may be fetched over plain HTTP",
            sink="token validation key retrieval",
            reason=("An attacker on the network path can serve their own signing keys, making forged tokens "
                    "validate. Keep RequireHttpsMetadata on outside local development."),
        ))


RESPONSE_METHODS = {"Ok", "BadRequest", "Problem", "ValidationProblem", "Content", "Json", "StatusCode", "NotFound",
                    "Conflict", "UnprocessableEntity", "Text", "InternalServerError", "WriteAsync",
                    "WriteAsJsonAsync", "Created", "Accepted"}
RESPONSE_TYPES = {"ObjectResult", "BadRequestObjectResult", "JsonResult", "ContentResult", "ProblemDetails",
                  "OkObjectResult", "UnprocessableEntityObjectResult", "ConflictObjectResult"}
ENDPOINT_RETURN_RE = re.compile(r"\b(?:IActionResult|IResult|ActionResult|Results<|IHttpActionResult|HttpResponseMessage)")
DEV_GUARD_RE = re.compile(r"(?i)IsDevelopment|IncludeExceptionDetails|ShowDetailedErrors|DetailedErrors|Debugger\.IsAttached")


LEAK_RANK = {None: 0, "message": 1, "full": 2}
PASS_THROUGH_CALLS = {"Format", "Concat", "Join", "Append", "AppendLine", "AppendFormat", "Serialize",
                      "SerializeObject", "ToJson"}


def _max_level(a, b):
    return a if LEAK_RANK[a] >= LEAK_RANK[b] else b


def _exception_leak_level(expr, names: dict, src: bytes, ta=None) -> str | None:
    """How much exception data expr exposes: 'full' (stack trace / whole object), 'message', or None.

    `names` maps the catch variable (value None) and locals derived from it inside the catch
    (value 'message' / 'full', e.g. `var detail = ex.ToString();`) — the variable name itself does not matter.
    """
    level = None
    for n in iter_nodes(expr):
        if n.type not in {"identifier", "member_access_expression"} or node_text(n, src).replace("?", "").replace(" ", "") not in names:
            continue
        if n.type == "member_access_expression" and n.parent is not None and n.parent.type == "member_access_expression" and (
                n.parent.child_by_field_name("expression") or n.parent).id != n.id:
            continue
        alias_level = names[node_text(n, src)]
        if alias_level is not None:  # a local that already holds exception text
            if not (n.parent is not None and n.parent.type == "member_access_expression"
                    and (n.parent.child_by_field_name("name") or n.parent).id == n.id):
                level = _max_level(level, alias_level)
            continue
        parent = n.parent
        if parent is not None and parent.type == "member_access_expression" and (parent.child_by_field_name("expression") or parent).id == n.id:
            member = node_text(parent.child_by_field_name("name"), src)
            if member == "InnerException":
                gp = parent.parent
                while gp is not None and gp.type in {"conditional_access_expression", "member_binding_expression"}:
                    gp = gp.parent
                tail = node_text(gp, src) if gp is not None else ""
                member = "Message" if re.search(r"InnerException\??\.Message\b", tail) else "StackTrace"
            if member == "Message":
                level = _max_level(level, "message")
            elif member in {"StackTrace", "ToString", "Data", "Source", "TargetSite"}:
                return "full"
            continue
        if parent is None:
            continue
        if parent.type == "argument":
            # Whole exception passed as an argument: only a leak if that call *is* the response or a string
            # builder; handing it to a project helper (logger, mapper, error-code builder) is not a leak by itself.
            owner = parent.parent.parent if parent.parent is not None else None
            if owner is not None and owner.type == "invocation_expression":
                _, inv_name = invocation_name(owner, src)
                if inv_name in RESPONSE_METHODS or inv_name in PASS_THROUGH_CALLS:
                    return "full"
                lvl = _helper_exposes(ta, owner, parent, src) if ta is not None else None
                if lvl is not None:
                    level = _max_level(level, lvl)
            elif owner is not None and owner.type == "object_creation_expression":
                ctype = owner.child_by_field_name("type")
                if ctype is not None and node_text(ctype, src).split(".")[-1] in RESPONSE_TYPES:
                    return "full"
            continue
        if parent.type in {"interpolation", "binary_expression", "return_statement",
                           "anonymous_object_member_declarator", "arrow_expression_clause"}:
            return "full"  # the whole exception object: ToString() includes type, message and stack trace
    return level


def _helper_exposes(ta, inv, arg, src: bytes) -> str | None:
    """`Describe(ex, id)`: a same-file helper that returns text and renders the exception parameter it receives
    ('full' when it prints the stack trace / the whole exception, 'message' when only Message)."""
    args = call_arguments(inv)
    idx = next((i for i, a in enumerate(args) if a.start_byte >= arg.start_byte and a.end_byte <= arg.end_byte), None)
    if idx is None:
        return None
    best = None
    for m in ta._local_callees(inv):
        ret = m.child_by_field_name("returns")
        if ret is None or node_text(ret, src).strip() in {"void", "Task", "bool", "int"}:
            continue
        ps = ta._params(m)
        pn = ps[idx].child_by_field_name("name") if idx < len(ps) else None
        body = m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)
        if pn is None or body is None:
            continue
        name = re.escape(node_text(pn, src))
        text = node_text(body, src)
        if re.search(rf"\b{name}\s*\??\.\s*(?:StackTrace|ToString\s*\(|Source\b|TargetSite\b|Data\b)", text) or re.search(
                rf"\b{name}\s*\??\.\s*InnerException(?!\s*\??\.\s*Message)", text) or re.search(
                rf"(?:\$\"[^\"]*\{{{name}\}}|\+\s*{name}\b|\b{name}\s*\+|AppendLine\(\s*{name}\s*\)|Append\(\s*{name}\s*\))", text):
            best = _max_level(best, "full")
        elif re.search(rf"\b{name}\s*\??\.\s*(?:InnerException\s*\??\.\s*)?Message\b", text):
            best = _max_level(best, "message")
    return best


def _catch_aliases(body, exname: str, src: bytes, ta=None) -> dict:
    """{catch var: None} plus locals inside the catch that copy exception text (any names)."""
    return _alias_scan(body, {exname: None}, exname, src, ta)


def _alias_scan(body, names: dict, exname: str, src: bytes, ta=None) -> dict:
    for n in iter_nodes(body):
        target, value = None, None
        if n.type == "variable_declarator":
            target = n.child_by_field_name("name")
            vals = [c for c in n.children if c.is_named and (target is None or c.id != target.id)]
            value = vals[-1] if vals else None
        elif n.type == "assignment_expression":
            target, value = n.child_by_field_name("left"), n.child_by_field_name("right")
        if target is None or value is None or target.type != "identifier":
            continue
        if value.type in {"identifier", "member_access_expression"} and node_text(value, src).replace("?", "") == exname:
            names[node_text(target, src)] = None  # `var e2 = ex;`: another name for the exception, judged by what is read from it
            continue
        lvl = _exception_leak_level(value, names, src, ta)
        if lvl is not None:
            names[node_text(target, src)] = lvl
    return names


def _is_endpoint_function(fn, src: bytes) -> bool:
    if fn is None:
        return False
    if fn.type == "method_declaration":
        from .common import HTTP_ATTR_NAMES, extract_attribute_names
        if extract_attribute_names(fn, src) & HTTP_ATTR_NAMES:
            return True
        ret = fn.child_by_field_name("returns") or fn.child_by_field_name("type")
        return ret is not None and bool(ENDPOINT_RETURN_RE.search(node_text(ret, src)))
    if fn.type == "lambda_expression":
        arg = fn.parent
        inv = enclosing(arg, {"invocation_expression"}) if arg is not None and arg.type == "argument" else None
        return inv is not None and invocation_name(inv, src)[1].startswith("Map")
    return False


RESPONSE_RECV_RE = re.compile(r"(?:^|\.)Response(?:\.Output)?$")
PAGE_CONTROL_RE = re.compile(r"\b(?:TextBox|Label|Literal|HtmlGenericControl|HtmlTextArea)\s+(\w+)\s*[;,=]")


def _page_controls(ctx: dict, src: bytes) -> set[str]:
    """Fields declared as a WebForms control that renders text to the page (per file, cached)."""
    if "_page_controls" not in ctx:
        text = src.decode("utf-8", errors="ignore")
        # only ASP.NET (System.Web) pages: WinForms / WPF controls are desktop UI, not a response to a client
        ctx["_page_controls"] = set(PAGE_CONTROL_RE.findall(text)) if "System.Web" in text else set()
    return ctx["_page_controls"]


def rule_exception_leak(node, src: bytes, ctx: dict, out: list):
    if node.type != "catch_clause":
        return
    decl = next((c for c in node.children if c.type == "catch_declaration"), None)
    name_node = decl.child_by_field_name("name") if decl is not None else None
    body = node.child_by_field_name("body") or next((c for c in node.children if c.type == "block"), None)
    if name_node is None or body is None:
        return
    exname = node_text(name_node, src)
    aliases = _catch_aliases(body, exname, src, ctx.get('taint'))
    _report_leaks(body, aliases, exname, src, ctx, out, endpoint_returns=True)


FEATURE_RE = re.compile(r"\bIExceptionHandler(?:Path)?Feature\b")


def rule_exception_handler(node, src: bytes, ctx: dict, out: list):
    """Global exception handlers: the exception reaches the code through `IExceptionHandlerFeature.Error`,
    `ExceptionContext.Exception` or the `Exception` parameter of `IExceptionHandler.TryHandleAsync`."""
    if node.type not in {"lambda_expression", "method_declaration", "local_function_statement"}:
        return
    body = node.child_by_field_name("body") or next((c for c in node.children if c.type == "arrow_expression_clause"), None)
    if body is None:
        return
    names: dict = {}
    first = None
    params = node.child_by_field_name("parameters")
    for p in (params.children if params is not None else []):
        pt, pn = p.child_by_field_name("type"), p.child_by_field_name("name")
        if pt is None or pn is None:
            continue
        tn = node_text(pt, src).split(".")[-1]
        nm = node_text(pn, src)
        if tn == "Exception" and node.type == "method_declaration" and node_text(node.child_by_field_name("name"), src) == "TryHandleAsync":
            names[nm] = None
            first = first or nm
        elif tn == "ExceptionContext":
            names[f"{nm}.Exception"] = None
            first = first or f"{nm}.Exception"
        elif FEATURE_RE.search(node_text(pt, src)):
            names[f"{nm}.Error"] = None
            first = first or f"{nm}.Error"
    for d in iter_nodes(body):
        if d.type == "variable_declarator":
            nm = d.child_by_field_name("name")
            if nm is not None and FEATURE_RE.search(node_text(d, src)):
                names[f"{node_text(nm, src)}.Error"] = None
                first = first or f"{node_text(nm, src)}.Error"
    if not names:
        return
    aliases = _alias_scan(body, names, first, src, ctx.get("taint"))
    _report_leaks(body, aliases, first, src, ctx, out, endpoint_returns=False)


def _report_leaks(body, aliases: dict, exname: str, src: bytes, ctx: dict, out: list, endpoint_returns: bool):
    reported = ctx.setdefault("_leak_reported", set())
    for n in iter_nodes(body):
        candidate = None
        if n.type == "invocation_expression":
            recv, name = invocation_name(n, src)
            if name in RESPONSE_METHODS or (name in {"Write", "WriteLine", "BinaryWrite"} and
                                            RESPONSE_RECV_RE.search(recv)):
                args = n.child_by_field_name("arguments")
                candidate = args
        elif n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            parts = node_text(left, src).removeprefix("this.").split(".") if left is not None else []
            # WebForms page control shown to the user: textBox.Text = ex.ToString()
            if len(parts) == 2 and parts[1] in {"Text", "InnerHtml", "InnerText"} and parts[0] in _page_controls(ctx, src):
                candidate = n.child_by_field_name("right")
        elif n.type == "object_creation_expression":
            ctype = n.child_by_field_name("type")
            if ctype is not None and node_text(ctype, src).split(".")[-1] in RESPONSE_TYPES:
                candidate = n
        elif n.type == "return_statement" and endpoint_returns:
            fn = enclosing(n, {"method_declaration", "lambda_expression", "local_function_statement"})
            if _is_endpoint_function(fn, src):
                candidate = n
        if candidate is None:
            continue
        level = _exception_leak_level(candidate, aliases, src, ctx.get('taint'))
        if level is None or line_of(n) in reported:
            continue
        guard_if = enclosing(n, {"if_statement", "conditional_expression"})
        if guard_if is not None and DEV_GUARD_RE.search(node_text(guard_if, src)[:300]):
            continue
        reported.add(line_of(n))
        full = level == "full"
        out.append(make_finding(
            "EXCEPTION_DETAILS_IN_RESPONSE", line_of(n), severity="medium" if full else "low",
            source=(f"exception '{exname}' stack trace / ToString() returned to the client" if full
                    else f"exception '{exname}'.Message returned to the client"),
            guard="internal error details in HTTP response (no generic error + correlation id)",
            sink="HTTP response body",
            reason=("Exception text leaks SQL fragments, file paths, hostnames, library versions"
                    + (" and the full stack trace" if full else "")
                    + " to callers, which maps the system for an attacker. Log it server-side and return a "
                      "generic message with a correlation id."),
        ))


def hints_for(code: str) -> dict:
    return {
        "ldap": any(k in code for k in ("DirectorySearcher", "SearchRequest", "Ldap", "DirectoryEntry")),
        "xpath": any(k in code for k in ("XPath", "SelectNodes", "SelectSingleNode")),
        "regex": "Regex" in code or "GeneratedRegex" in code,
        "cookie": "Cookie" in code,
        "log": "Log" in code,
        "jwt": "RequireHttpsMetadata" in code,
        "catch": "catch" in code,
        "handler": "IExceptionHandler" in code or "ExceptionContext" in code,
    }


def run(node, src: bytes, ctx: dict, out: list, hints: dict):
    t = node.type
    if hints["ldap"] and t in {"assignment_expression", "object_creation_expression"}:
        rule_ldap(node, src, ctx, out)
    if hints["xpath"] and t == "invocation_expression":
        rule_xpath(node, src, ctx, out)
    if hints["regex"] and t in {"object_creation_expression", "invocation_expression"}:
        rule_regex(node, src, ctx, out)
        rule_redos(node, src, ctx, out)
    if t == "assignment_expression":
        if hints["cookie"]:
            rule_cookie(node, src, ctx, out)
        if hints["jwt"]:
            rule_jwt_https(node, src, ctx, out)
    if hints["cookie"] and t == "invocation_expression":
        rule_cookie_default(node, src, ctx, out)
    if hints["log"] and t == "invocation_expression":
        rule_log_sensitive(node, src, ctx, out)
    if hints["catch"] and t == "catch_clause":
        rule_exception_leak(node, src, ctx, out)
    if hints["handler"]:
        rule_exception_handler(node, src, ctx, out)


# ---------------------------------------------------------------------------------------- REDOS
CS_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
REGEX_INSTANCE_METHODS = {"IsMatch", "Match", "Matches", "Replace", "Split", "Count", "EnumerateMatches"}


def cs_string_value(expr, src: bytes, strvals: dict | None = None) -> str | None:
    """Value of a plain C# string expression (regular, verbatim, raw, or a name bound to one); None otherwise."""
    if expr is None:
        return None
    txt = node_text(expr, src)
    if expr.type == "verbatim_string_literal" and txt.startswith('@"') and txt.endswith('"'):
        return txt[2:-1].replace('""', '"')
    if expr.type == "string_literal" and len(txt) >= 2 and txt[0] == '"':
        return re.sub(r"\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{1,4}|.)", lambda m: (
            chr(int(m.group(1)[1:], 16)) if m.group(1)[0] in "ux" and len(m.group(1)) > 1
            else CS_ESCAPES.get(m.group(1), m.group(1))), txt[1:-1], flags=re.S)
    if expr.type == "raw_string_literal":
        m = re.fullmatch(r'("{3,})(.*?)\1', txt, re.S)
        return m.group(2).strip("\r\n") if m else None
    if expr.type == "identifier" and strvals:
        return strvals.get(txt)
    return None


def _cs_flags(text: str) -> str:
    return ("i" if "IgnoreCase" in text else "") + ("s" if "Singleline" in text else "") + \
        ("x" if "IgnorePatternWhitespace" in text else "")


def _cs_regex_info(args, src: bytes, strvals, positional_timeout: int, pattern_idx: int):
    """(pattern, flags, has_timeout, non_backtracking) from constructor / static-call arguments."""
    pat = cs_string_value(args[pattern_idx], src, strvals) if len(args) > pattern_idx else None
    if not pat:
        return None
    text = " ".join(node_text(a, src) for a in args)
    timeout = len(args) >= positional_timeout or bool(re.search(r"TimeSpan|[mM]atchTimeout", text))
    return pat, _cs_flags(text), timeout, "NonBacktracking" in text


def _creation_args(creation) -> list:
    """Arguments of `new Regex(...)` and of the target-typed `new(...)` (which has no `arguments` field)."""
    if creation.child_by_field_name("arguments") is not None:
        return call_arguments(creation)
    al = next((c for c in creation.children if c.type == "argument_list"), None)
    return [next((x for x in a.children if x.is_named and x.type != "name_colon"), a)
            for a in (al.children if al is not None else []) if a.type == "argument"]


def _cs_defs(root, src: bytes) -> dict:
    strvals: dict[str, str | None] = {}
    nodes = list(iter_nodes(root))
    for n in nodes:
        if n.type == "variable_declarator":
            name = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
            val = next((c for c in n.children if c.type in {"string_literal", "verbatim_string_literal",
                                                           "raw_string_literal"}), None)
            if name is not None and val is not None:
                key = node_text(name, src)
                strvals[key] = None if key in strvals else cs_string_value(val, src)
    regexes: dict[str, tuple] = {}
    for n in nodes:
        info, name = None, None
        if n.type in {"variable_declarator", "property_declaration"}:
            holder = n.parent if n.type == "variable_declarator" else n
            htype = holder.child_by_field_name("type") if holder is not None else None
            creation = next((c for c in n.children if c.type in {"object_creation_expression",
                                                                "implicit_object_creation_expression"}), None)
            if creation is None and n.type == "property_declaration":
                creation = n.child_by_field_name("value")
            if creation is None or creation.type not in {"object_creation_expression",
                                                         "implicit_object_creation_expression"}:
                continue
            ctype = creation.child_by_field_name("type") if creation.type == "object_creation_expression" else htype
            if ctype is None or node_text(ctype, src).split(".")[-1] != "Regex":
                continue
            nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
            name = node_text(nm, src) if nm is not None else None
            info = _cs_regex_info(_creation_args(creation), src, strvals, 3, 0)
        elif n.type == "method_declaration":
            for attr in iter_nodes(n):
                if attr.type == "attribute" and node_text(attr, src).startswith("GeneratedRegex"):
                    al = next((c for c in attr.children if c.type == "attribute_argument_list"), None)
                    aargs = [next((x for x in c.children if x.is_named and x.type != "name_equals"), None)
                             for c in (al.children if al is not None else []) if c.type == "attribute_argument"]
                    aargs = [a for a in aargs if a is not None]
                    nm = n.child_by_field_name("name")
                    info = _cs_regex_info(aargs, src, strvals, 3, 0)
                    name = node_text(nm, src) if nm is not None else None
                    break
        if info and name:
            regexes[name] = (None if name in regexes else info)
    return {k: v for k, v in regexes.items() if v}


def _cs_param_names(node, src: bytes) -> set[str]:
    m = enclosing(node, {"method_declaration", "local_function_statement", "constructor_declaration"})
    names: set[str] = set()
    if m is not None:
        pl = m.child_by_field_name("parameters")
        for p in (pl.children if pl is not None else []):
            nm = p.child_by_field_name("name") if p.type == "parameter" else None
            if nm is not None:
                names.add(node_text(nm, src))
    return names


def rule_redos(node, src: bytes, ctx: dict, out: list):
    if node.type != "invocation_expression":
        return
    recv, name = invocation_name(node, src)
    if name not in REGEX_INSTANCE_METHODS:
        return
    args = call_arguments(node)
    if not args:
        return
    if "_redos" not in ctx:
        root = node
        while root.parent is not None:
            root = root.parent
        ctx["_redos"] = _cs_defs(root, src), {}
    defs = ctx["_redos"][0]
    info, subject = None, None
    rtxt = recv.strip()
    if rtxt.split(".")[-1] == "Regex" and rtxt in {"Regex", "System.Text.RegularExpressions.Regex"}:
        subject = args[0]
        info = _cs_regex_info(args, src, None, 4, 1) if len(args) >= 2 else None
    else:
        inv = node.child_by_field_name("function")
        target = inv.child_by_field_name("expression") if inv is not None and inv.type == "member_access_expression" else None
        if target is None:
            return
        subject = args[0]
        if target.type == "object_creation_expression":
            ctype = target.child_by_field_name("type")
            if ctype is not None and node_text(ctype, src).split(".")[-1] == "Regex":
                info = _cs_regex_info(call_arguments(target), src, None, 3, 0)
        else:
            key = re.sub(r"\(\s*\)$", "", node_text(target, src)).split(".")[-1]
            info = defs.get(key)
    if not info or info[3]:
        return
    pattern, flags, has_timeout, _ = info
    a = redos.analyze(pattern, "net", flags)
    if a is None:
        return
    origin = _taint(node, ctx, subject)
    state = "tainted" if origin else "other"
    if not origin and subject.type == "identifier" and node_text(subject, src) in _cs_param_names(node, src):
        state, origin = "param", f"parameter '{node_text(subject, src)}' of the enclosing method"
    sev = redos.verdict(a, state, has_timeout)
    sink = f"Regex {name}() on /{short(pattern, 60)}/"
    if sev:
        out.append(make_finding("REDOS", line_of(node), severity=sev, **redos.fields(a, state, origin, sink, has_timeout)))
    elif a.kind is None and state == "tainted" and not has_timeout and (a.unbounded >= 2 or a.quantified_group):
        out.append(make_finding(
            "REDOS", line_of(node), severity="low", source=origin,
            guard="regex with repetition matched against request data, no match timeout (and not RegexOptions.NonBacktracking)",
            sink=sink,
            reason=("No timeout means a pattern that backtracks heavily on a crafted string can pin a CPU core. Pass a "
                    "TimeSpan matchTimeout, or use RegexOptions.NonBacktracking (.NET 7+).")))
