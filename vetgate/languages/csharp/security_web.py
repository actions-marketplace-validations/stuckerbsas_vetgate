"""csharp-security, web/transport rules: SSRF, OPEN_REDIRECT, XSS_RAW_HTML, XXE, CERT_VALIDATION_DISABLED,
JWT_VALIDATION_DISABLED, INSECURE_RANDOM, CORS_PERMISSIVE.

Taint rules reuse the intra-procedural TaintAnalyzer. SSRF and OPEN_REDIRECT use "leading" taint: only flagged
when request data controls the start of the URL (scheme/host), not when it is a query value under a fixed origin.
"""
import re

from .common import (
    TaintAnalyzer, call_arguments, enclosing, enclosing_member_name, invocation_name, iter_nodes, line_of,
    make_finding, node_text, short, stored_taint,
)

RULE_SEVERITY = {
    "SSRF": "high",
    "OPEN_REDIRECT": "medium",
    "XSS_RAW_HTML": "high",
    "XXE": "high",
    "CERT_VALIDATION_DISABLED": "high",
    "JWT_VALIDATION_DISABLED": "high",
    "INSECURE_RANDOM": "medium",
    "CORS_PERMISSIVE": "high",
}

HTTP_URL_METHODS = {
    "GetAsync", "PostAsync", "PutAsync", "DeleteAsync", "PatchAsync", "GetStringAsync", "GetByteArrayAsync",
    "GetStreamAsync", "GetFromJsonAsync", "PostAsJsonAsync", "PutAsJsonAsync", "PatchAsJsonAsync",
    "DownloadString", "DownloadStringTaskAsync", "DownloadData", "DownloadDataTaskAsync", "DownloadFile",
    "DownloadFileTaskAsync", "OpenRead", "OpenReadTaskAsync", "UploadString", "UploadStringTaskAsync",
}
SSRF_GUARDS = [re.compile(p) for p in (
    r"\.Host\b", r"\.Authority\b", r"\b\w*(?:Allow|allow|Trusted|trusted|Whitelist|whitelist)\w*\s*\.\s*Contains\(",
    r"\bIs(?:Allowed|Trusted|Safe|Valid)\w*\(", r"\.StartsWith\(",
)]
REDIRECT_METHODS = {"Redirect", "RedirectPermanent", "RedirectPreserveMethod", "RedirectPermanentPreserveMethod"}
LOCATION_HEADER_METHODS = {"Add", "Append", "AddHeader", "AppendHeader", "SetCommaSeparatedValues",
                           "AppendCommaSeparatedValues", "TryAdd"}
REDIRECT_GUARDS = [re.compile(p) for p in (
    r"IsLocalUrl\(", r"IsUrlLocalToHost\(", r"\.StartsWith\(",
    r"(?i)\b_?(?:s_|m_)?(?:allow(?:ed)?|trusted|valid|whitelist(?:ed)?|known|permitted|safe)\w*\s*\.\s*Contains(?:Key)?\(",
    r"\bIs(?:Allowed|Trusted|Safe|Valid|Local)\w*\(", r"UriKind\.Relative", r"\.Host\b",
)]
HTML_TYPE_RE = re.compile(r'"\s*text/html', re.IGNORECASE)
# System.Web writers: Response.Write(x), HttpResponse.Write(x), Response.Output.Write(x), HttpContext.Current.Response.Write(x)
RESPONSE_WRITE_RE = re.compile(r"(?:^|\.)(?:[Rr]esponse|HttpResponse|httpResponse)(?:\.Output)?$")
NON_HTML_CT_RE = re.compile(r"ContentType\s*=\s*\"\s*(?:application/(?:json|xml|javascript|octet-stream|pdf)|text/(?:plain|xml|css|csv|javascript)|image/)",
                            re.IGNORECASE)
CERT_CALLBACKS = {"ServerCertificateCustomValidationCallback", "ServerCertificateValidationCallback",
                  "RemoteCertificateValidationCallback", "CertificateValidationCallback"}
JWT_FLAGS_FALSE = {"ValidateIssuerSigningKey", "RequireSignedTokens", "ValidateLifetime", "RequireExpirationTime"}
RANDOM_SECURITY_RE = re.compile(
    r"(?i:token|passw|pwd|secret|otp|nonce|salt|api_?key|reset|verif|session|csrf|xsrf|invite|activation|"
    r"recovery|credential)|\bkey\b|Key\b|\bpin\b|Pin\b|\bcode\b|Code\b",
)
RANDOM_BENIGN_RE = re.compile(
    r"jitter|delay|backoff|retry|sample|shuffle|color|colour|test|speed|demo|fake|seed|noise|chaos|spread|"
    r"stagger|bucket|shard|partition|pick|choose|weight|lorem",
    re.IGNORECASE,
)


def taint_scope_text(node, src: bytes) -> str:
    scope = enclosing(node, {"method_declaration", "local_function_statement", "lambda_expression",
                             "constructor_declaration", "accessor_declaration"})
    return node_text(scope, src) if scope is not None else ""


def _non_html_dominates(node, src: bytes) -> bool:
    """True only if an unconditional non-HTML `ContentType = ...` statement precedes the write
    in the same block (or an enclosing one), and the method never sets text/html."""
    if HTML_TYPE_RE.search(taint_scope_text(node, src)):
        return False
    cur = node
    while cur is not None and cur.type not in {"method_declaration", "local_function_statement",
                                              "lambda_expression", "constructor_declaration",
                                              "accessor_declaration"}:
        parent = cur.parent
        if parent is not None and parent.type == "block":
            for sib in parent.named_children:
                if sib.start_byte >= cur.start_byte:
                    break
                if sib.type == "expression_statement" and NON_HTML_CT_RE.search(node_text(sib, src)):
                    return True
        cur = parent
    return False


def _taint_ctx(node, ctx):
    taint: TaintAnalyzer = ctx["taint"]
    scope = taint.scope_of(node)
    return taint, scope


def _guarded(taint: TaintAnalyzer, scope, patterns) -> set[str]:
    return taint.guarded_names(scope, patterns) if scope is not None else set()


def _leading(node, expr, ctx, guards, flow: bool = False):
    taint, scope = _taint_ctx(node, ctx)
    if scope is None or expr is None:
        return None
    guarded = _guarded_at(taint, scope, node, guards) if flow else _guarded(taint, scope, guards)
    lead = {k: v for k, v in taint.tainted(scope, "leading").items() if k not in guarded}
    return taint.leading_taint(expr, lead)


EXITS = {"return_statement", "throw_statement", "throw_expression", "break_statement", "continue_statement"}


def _checks(cond, src: bytes, patterns) -> list:
    """Innermost sub-expressions of cond that are a guard check: an invocation whose head (receiver.Method( without
    the arguments) matches, or a matching member access (u.Host). A wrapper call around a check is not a check."""
    found = []
    for n in iter_nodes(cond):
        if n.type == "invocation_expression":
            fn = n.child_by_field_name("function")
            txt = (node_text(fn, src) + "(") if fn is not None else ""
        elif n.type == "member_access_expression":
            txt = node_text(n, src)
        else:
            continue
        if any(p.search(txt) for p in patterns):
            found.append(n)
    return [n for n in found if not any(o is not n and n.start_byte <= o.start_byte and o.end_byte <= n.end_byte
                                        for o in found)]


def _implied(root, target, value: bool, src: bytes, call_root: bool = False):
    """Value target must have when root evaluates to `value` (None when root does not decide it). Walks top-down
    through parentheses, `!`, `&&` (only a true && fixes its operands), `||` (only a false || does), `== true/false`,
    `!= true/false` and `is [not] true/false`."""
    path, a = [], target
    while a is not None and a.id != root.id:
        path.append(a)
        a = a.parent
    if a is None:
        return None
    path.reverse()
    node, val = root, value
    wrapper = call_root and root.type == "invocation_expression"
    for child in path:
        t = node.type
        if t not in {"invocation_expression", "argument_list", "argument"}:
            wrapper = False
        if t == "parenthesized_expression":
            pass
        elif t == "prefix_unary_expression":
            if not node_text(node, src).lstrip().startswith("!"):
                return None
            val = not val
        elif t == "binary_expression":
            op = node_text(node.child_by_field_name("operator"), src) if node.child_by_field_name("operator") else ""
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            other = right if left is not None and left.id == child.id else left
            otext = node_text(other, src).strip() if other is not None else ""
            if op == "&&":
                if not val:
                    return None
            elif op == "||":
                if val:
                    return None
            elif op in {"==", "!="} and otext in {"true", "false"}:
                val = (val == (otext == "true")) if op == "==" else (val != (otext == "true"))
            else:
                return None
        elif t == "is_pattern_expression":
            pat = re.sub(r"\s+", " ", node_text(node, src)[child.end_byte - node.start_byte:]).strip()
            m = re.fullmatch(r"is (not )?(true|false)", pat)
            if not m:
                return None
            truth = (m.group(2) == "true") != bool(m.group(1))  # `is true` / `is not false` keep the value
            val = val if truth else not val
        elif (t == "invocation_expression" and wrapper and node.id == root.id) or \
                (t in {"argument_list", "argument"} and wrapper):
            pass  # Ensure(...) / ThrowIf(...) root call: its argument is the asserted expression
        else:
            return None
        node = child
    return val


def _exits(branch) -> bool:
    return branch is not None and (branch.type in EXITS or any(c.type in EXITS for c in iter_nodes(branch)))


def _inside(node, container) -> bool:
    return container is not None and container.start_byte <= node.start_byte and node.end_byte <= container.end_byte


def _ids(n, src: bytes) -> set[str]:
    return {node_text(i, src) for i in iter_nodes(n) if i.type == "identifier"}


def _reassigned(body, names: set[str], after: int, before: int, src: bytes) -> set[str]:
    """Names assigned anywhere in the method besides their declaration (=, compound, ++/--, out/ref, tuple
    deconstruction, inside loops and lambdas): execution order is not tracked, so any later write may run first."""
    hit = set()
    for n in iter_nodes(body):
        if n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            if left is not None:
                # m.ReturnUrl = x / this.u = x: any identifier in the target (root object included) counts
                hit |= (_ids(left, src) | {node_text(left, src).removeprefix("this.")}) & names
        elif n.type in {"postfix_unary_expression", "prefix_unary_expression"} and \
                re.search(r"\+\+|--", node_text(n, src)):
            hit |= _ids(n, src) & names
        elif n.type == "argument" and re.match(r"\s*(?:out|ref)\b", node_text(n, src)):
            hit |= _ids(n, src) & names
    return hit


ASSERT_RECEIVERS_SKIP = {"Debug", "Trace", "Contract", "Assert"}


def _guarded_at(taint: TaintAnalyzer, scope, sink, patterns) -> set[str]:
    """Names a guard protects at this sink: the sink sits in the branch where the check is implied true
    (if/ternary/while, with !, &&, ||, == false and `is not` handled), or an earlier if exits whenever the check
    fails (also through a stored bool `var ok = IsLocalUrl(u); if (!ok) return;`), or an earlier throwing guard
    call (Ensure*/Validate*/Guard* asserting it, ThrowIf* refuting it; Debug/Trace.Assert do not count).
    Names reassigned between the guard and the sink lose the protection."""
    src = taint.src
    names: set[str] = set()
    body = scope.child_by_field_name("body") or scope

    def take(root, value, since, call_root=False):
        for chk in _checks(root, src, patterns):
            if _implied(root, chk, value, src, call_root) is True:
                ids = _ids(chk, src)
                names.update(ids - _reassigned(body, ids, since, sink.start_byte, src))

    a = sink.parent
    while a is not None and a.id != scope.id:
        if a.type in {"if_statement", "conditional_expression", "while_statement"}:
            cond = a.child_by_field_name("condition")
            yes = a.child_by_field_name("consequence") or a.child_by_field_name("body")
            no = a.child_by_field_name("alternative")
            if cond is not None and _inside(sink, yes):
                take(cond, True, cond.end_byte)
            elif cond is not None and _inside(sink, no):
                take(cond, False, cond.end_byte)
        a = a.parent
    stored: dict[str, tuple[set[str], int]] = {}  # bool local -> (names its initializer asserts, decl end)
    for n in iter_nodes(body):
        if n.end_byte > sink.start_byte:
            continue
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
            vals = [c for c in n.children if c.is_named and (nm is None or c.id != nm.id)]
            if nm is not None and vals:
                ids = set()
                for chk in _checks(vals[-1], src, patterns):
                    if _implied(vals[-1], chk, True, src) is True:
                        ids |= _ids(chk, src)
                if ids:
                    stored[node_text(nm, src)] = (ids, n.end_byte)
        elif n.type == "if_statement":
            cond = n.child_by_field_name("condition")
            if cond is None or not _exits(n.child_by_field_name("consequence")) or _inside(sink, n):
                continue
            take(cond, False, n.end_byte)  # past the if, the condition was false
            for var, (vids, decl_end) in stored.items():
                for ref in (i for i in iter_nodes(cond) if i.type == "identifier" and node_text(i, src) == var):
                    if _implied(cond, ref, False, src) is True and not _reassigned(body, vids | {var}, decl_end,
                                                                                   sink.start_byte, src):
                        names |= vids
        elif n.type == "expression_statement":
            inv = next((c for c in n.children if c.type == "invocation_expression"), None)
            if inv is None:
                continue
            recv, mname = invocation_name(inv, src)
            if recv.replace("global::", "").split(".")[-1] in ASSERT_RECEIVERS_SKIP:
                continue
            # exact polarity only, single boolean argument: ThrowIf(c) / ThrowIfTrue(c) refute c,
            # ThrowIfFalse(c) / Ensure(c) / Ensure.True(c) / Guard.IsTrue(c) assert it; other variants do not count
            if len(call_arguments(inv)) != 1:
                continue
            asserted = {"ThrowIf": False, "ThrowIfTrue": False, "ThrowIfFalse": True, "Ensure": True,
                        "EnsureTrue": True, "True": True, "IsTrue": True}.get(mname)
            if mname in {"True", "IsTrue"} and recv.split(".")[-1] not in {"Ensure", "Guard", "Requires"}:
                asserted = None
            if asserted is not None:
                take(inv, asserted, n.end_byte, True)
    return names


def _is_literal_true_lambda(expr, src: bytes) -> bool:
    if expr is None or expr.type != "lambda_expression":
        return False
    body = expr.child_by_field_name("body")
    if body is None:
        return False
    if body.type == "boolean_literal":
        return node_text(body, src) == "true"
    if body.type == "block":
        stmts = [c for c in body.children if c.is_named and c.type != "comment"]
        return (len(stmts) == 1 and stmts[0].type == "return_statement"
                and re.fullmatch(r"return\s+true\s*;", node_text(stmts[0], src)) is not None)
    return False


def _assignment_parts(node, src: bytes):
    left = node.child_by_field_name("left")
    right = node.child_by_field_name("right")
    if left is None or right is None:
        return None, None, None
    lname = node_text(left, src).split(".")[-1].strip()
    op = node.child_by_field_name("operator")
    return lname, right, (node_text(op, src) if op is not None else "=")


HTTP_TYPE_HINT_RE = re.compile(r"(?i)http|web|rest|client|request|flurl|socket")


def _non_http_receiver(node, recv: str, src: bytes) -> bool:
    """`var service = new SessionService(); service.GetAsync(id)`: an SDK service fetching a resource by id (Stripe,
    repositories), not an HTTP client taking a URL. True only when the receiver's type is known from a local
    `new T(...)` in the same method / lambda and T does not look like an HTTP client."""
    recv = recv.strip()
    m = re.fullmatch(r"\(?\s*new\s+([\w.]+)\s*\([^()]*\)\s*\)?", recv)
    if m:
        tname = m.group(1).split(".")[-1]
        return not HTTP_TYPE_HINT_RE.search(tname)
    recv = re.sub(r"^this\.", "", recv)
    if not re.fullmatch(r"[A-Za-z_]\w*", recv):
        return False
    scope = node.parent
    while scope is not None and scope.type not in {"method_declaration", "local_function_statement",
                                                   "lambda_expression", "compilation_unit"}:
        scope = scope.parent
    if scope is None:
        return False
    types = []
    for d in iter_nodes(scope):
        if d.type == "variable_declarator" and d.start_byte < node.start_byte:
            dn = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
            if dn is None or node_text(dn, src) != recv:
                continue
            kids = [g for c in d.children for g in ([c] + (list(c.children) if c.type == "equals_value_clause" else []))]
            val = next((c for c in kids if c.type == "object_creation_expression"), None)
            if val is None:
                return False  # declared from something else (factory, DI): unknown type
            t = val.child_by_field_name("type")
            types.append(node_text(t, src).split(".")[-1].split("<")[0] if t is not None else "")
    if types:
        return all(t and not HTTP_TYPE_HINT_RE.search(t) for t in types)
    return _member_type_is_non_http(node, recv, src)


MEMBER_DECL_TYPES = {"class_declaration", "record_declaration", "struct_declaration", "record_struct_declaration"}


def _declared_type_names(cls, recv: str, src: bytes) -> list[str]:
    """Types declared for `recv` in the class: fields, properties, constructor / primary-constructor parameters."""
    types: list[str] = []

    def add(t):
        if t is not None:
            types.append(node_text(t, src).split(".")[-1].split("<")[0].strip("? "))

    for d in iter_nodes(cls):
        if d.type in {"parameter", "property_declaration"}:
            n = d.child_by_field_name("name")
            if n is not None and node_text(n, src) == recv:
                add(d.child_by_field_name("type"))
        elif d.type == "field_declaration":
            for vd in iter_nodes(d):
                if vd.type != "variable_declaration":
                    continue
                if any(node_text(c.child_by_field_name("name") or c, src) == recv
                       for c in vd.children if c.type == "variable_declarator"):
                    add(vd.child_by_field_name("type"))
    return types


def _member_type_is_non_http(node, recv: str, src: bytes) -> bool:
    """`private readonly IContentManager _contentManager;` ... `_contentManager.GetAsync(contentItemId)`: the receiver is
    an injected store / manager / repository whose declared type is not an HTTP client, so GetAsync takes an id."""
    cls = node.parent
    while cls is not None and cls.type not in MEMBER_DECL_TYPES:
        cls = cls.parent
    if cls is None:
        return False
    types = _declared_type_names(cls, recv, src)
    return bool(types) and all(t and not HTTP_TYPE_HINT_RE.search(t) for t in types)


def rule_ssrf(node, src: bytes, ctx: dict, out: list):
    url_expr, label = None, None
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in HTTP_URL_METHODS and args:
            if _non_http_receiver(node, recv, src) and \
                    not re.search(r"(?i)(?:url|uri|link|href|endpoint|address)(?!_?id\b)", node_text(args[0], src)):  # `linkId` is an id
                return
            url_expr, label = args[0], f"{(recv.split('.')[-1] or 'client')}.{name}"
        elif name == "Create" and recv.split(".")[-1] in {"WebRequest", "HttpWebRequest"} and args:
            url_expr, label = args[0], f"{recv.split('.')[-1]}.Create"
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is not None and node_text(ctype, src).split(".")[-1] == "HttpRequestMessage":
            args = call_arguments(node)
            if len(args) >= 2:
                url_expr, label = args[1], "new HttpRequestMessage"
    elif node.type == "assignment_expression":
        lname, right, _ = _assignment_parts(node, src)
        if lname in {"BaseAddress", "RequestUri"}:
            url_expr, label = right, lname
    if url_expr is None:
        return
    origin = _leading(node, url_expr, ctx, SSRF_GUARDS)
    if origin:
        out.append(make_finding(
            "SSRF", line_of(node), severity=RULE_SEVERITY["SSRF"],
            source=origin,
            guard="request data controls the URL scheme/host; no host allowlist check",
            sink=f"server-side HTTP request ({label})",
            reason=("The server fetches a URL chosen by the caller, so an attacker can reach internal services, "
                    "cloud metadata (169.254.169.254) or localhost admin ports. Build URLs from a fixed base and "
                    "validate the host against an allowlist."),
        ))


def rule_open_redirect(node, src: bytes, ctx: dict, out: list):
    target = None
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in REDIRECT_METHODS and args and recv.split(".")[-1] in {"", "Results", "TypedResults", "Response", "this", "base"}:
            target = args[0]
        elif name in LOCATION_HEADER_METHODS and len(args) >= 2 and recv.split(".")[-1] in {"Headers", "Response"} \
                and node_text(args[0], src).strip('@"').lower() == "location":
            target = args[1]  # Response.Headers.Append("Location", x) / Response.AddHeader("Location", x)
    elif node.type == "assignment_expression":
        lname, right, _ = _assignment_parts(node, src)
        left = node.child_by_field_name("left")
        if lname == "Location" and left is not None and re.search(r"(?i)headers|response", node_text(left, src)):
            target = right  # Response.Headers.Location = x / typedHeaders.Location = new Uri(x)
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is not None and node_text(ctype, src).split(".")[-1] in {"RedirectResult"}:
            args = call_arguments(node)
            target = args[0] if args else None
    if target is None:
        return
    origin = _leading(node, target, ctx, REDIRECT_GUARDS, flow=True)
    if origin:
        out.append(make_finding(
            "OPEN_REDIRECT", line_of(node), severity=RULE_SEVERITY["OPEN_REDIRECT"],
            source=origin,
            guard="redirect target not checked with Url.IsLocalUrl / allowlist",
            sink="HTTP redirect (Location header)",
            reason=("An attacker can craft a link on your domain that bounces users to a phishing site, or leaks "
                    "auth codes/tokens in OAuth flows. Use LocalRedirect or validate with Url.IsLocalUrl."),
        ))


def rule_xss_raw_html(node, src: bytes, ctx: dict, out: list):
    expr, label = None, None
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name == "Raw" and recv.split(".")[-1].lower() in {"html", "htmlhelper"} and args:
            expr, label = args[0], "Html.Raw"
        elif name in {"Content", "Text"} and len(args) >= 2 and HTML_TYPE_RE.search(node_text(args[1], src)):
            expr, label = args[0], f"{recv.split('.')[-1] + '.' if recv else ''}{name}(..., \"text/html\")"
        elif name == "Write" and args and RESPONSE_WRITE_RE.search(recv.replace(" ", "")):
            # Response.Write(...) is served as text/html unless the method sets another ContentType.
            if not _non_html_dominates(node, src):
                expr, label = args[0], f"{recv.split('.')[-1] + '.' if recv else ''}Write"
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        if tname in {"HtmlString", "MarkupString"}:
            args = call_arguments(node)
            expr, label = (args[0] if args else None), f"new {tname}"
    elif node.type == "cast_expression":
        ctype = node.child_by_field_name("type")
        if ctype is not None and node_text(ctype, src).split(".")[-1] == "MarkupString":
            expr, label = node.child_by_field_name("value"), "(MarkupString)"
    if expr is None:
        return
    taint, scope = _taint_ctx(node, ctx)
    origin = taint.expr_taint(expr, taint.tainted(scope)) if scope is not None else None
    stored = False
    if not origin:  # second order: a value read back from the database (low)
        origin = stored_taint(ctx, node, expr)
        stored = bool(origin)
    if origin:
        out.append(make_finding(
            "XSS_RAW_HTML", line_of(node), severity="low" if stored else RULE_SEVERITY["XSS_RAW_HTML"],
            confidence=0.5 if stored else 1.0,
            source=origin,
            guard="raw HTML output without HtmlEncoder / sanitizer",
            sink=f"HTML response ({label})",
            reason=("Request text is written as markup, so <script> or event-handler attributes run in other users' "
                    "browsers (session theft, actions as the victim). Encode with HtmlEncoder or sanitize."),
        ))


def rule_xxe(node, src: bytes, ctx: dict, out: list):
    if node.type != "assignment_expression":
        return
    lname, right, _ = _assignment_parts(node, src)
    rtxt = node_text(right, src).replace(" ", "") if right is not None else ""
    hit = None
    if lname == "DtdProcessing" and rtxt.endswith("DtdProcessing.Parse"):
        init = node.parent if node.parent is not None and node.parent.type == "initializer_expression" else None
        siblings = node_text(init, src).replace(" ", "") if init is not None else ""
        if "XmlResolver=null" in siblings:
            return  # no resolver: external entities cannot be fetched (entity expansion limits are a DoS concern)
        hit = "DtdProcessing = Parse"
    elif lname == "XmlResolver" and "XmlUrlResolver" in rtxt:
        hit = "XmlResolver = XmlUrlResolver"
    elif lname == "ProhibitDtd" and rtxt == "false":
        hit = "ProhibitDtd = false"
    if hit:
        out.append(make_finding(
            "XXE", line_of(node), severity=RULE_SEVERITY["XXE"],
            source=f"XML parser setting {hit}",
            guard="DTD processing / external entity resolution enabled",
            sink="XML parsing (external entities)",
            reason=("With DTDs and a resolver enabled, a crafted XML document can read local files, call internal "
                    "URLs (SSRF) or exhaust memory (billion laughs). Keep DtdProcessing.Prohibit and XmlResolver = null."),
        ))


def rule_cert_validation(node, src: bytes, ctx: dict, out: list):
    hit = None
    if node.type == "assignment_expression":
        lname, right, _ = _assignment_parts(node, src)
        if lname in CERT_CALLBACKS and _is_literal_true_lambda(right, src):
            hit = f"{lname} always returns true"
    elif node.type == "member_access_expression":
        name = node.child_by_field_name("name")
        if name is not None and node_text(name, src) == "DangerousAcceptAnyServerCertificateValidator":
            hit = "HttpClientHandler.DangerousAcceptAnyServerCertificateValidator"
    if hit:
        # Explicit per-target opt-out (e.g. `if (!config.VerifySsl)` for self-signed appliances) is a deliberate,
        # configurable decision: still reported, but as low so it does not block the default gate.
        cond_if = enclosing(node, {"if_statement"})
        cond = cond_if.child_by_field_name("condition") if cond_if is not None else None
        flag = node_text(cond, src) if cond is not None else ""
        opt_out = bool(re.search(r"(?i)verify|validat|ignore|skip|insecure|allowinvalid|trust|selfsigned", flag))
        out.append(make_finding(
            "CERT_VALIDATION_DISABLED", line_of(node),
            severity="low" if opt_out else RULE_SEVERITY["CERT_VALIDATION_DISABLED"],
            source=hit,
            guard=(f"TLS validation disabled behind config flag `{short(flag, 50)}`" if opt_out
                   else "TLS server certificate is accepted without validation"),
            sink="outbound TLS connection",
            reason=("Any certificate is trusted, so anyone on the network path can impersonate the server and read "
                    "or modify traffic, including credentials. Validate the chain or pin the expected thumbprint."),
        ))


def rule_jwt_validation(node, src: bytes, ctx: dict, out: list):
    if node.type != "assignment_expression":
        return
    lname, right, _ = _assignment_parts(node, src)
    rtxt = node_text(right, src).strip() if right is not None else ""
    hit = None
    if lname in JWT_FLAGS_FALSE and rtxt == "false":
        hit = f"{lname} = false"
    elif lname == "SignatureValidator":
        hit = "custom SignatureValidator (signature check bypassed)"
    if hit:
        out.append(make_finding(
            "JWT_VALIDATION_DISABLED", line_of(node), severity=RULE_SEVERITY["JWT_VALIDATION_DISABLED"],
            source=f"TokenValidationParameters: {hit}",
            guard="token signature / expiry not enforced",
            sink="JWT bearer authentication",
            reason=("Tokens that are unsigned, forged or expired are accepted, so anyone can mint a token for any "
                    "user or role. Keep signature, signing-key and lifetime validation on."),
        ))


def rule_insecure_random(node, src: bytes, ctx: dict, out: list):
    if node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is None or node_text(ctype, src).split(".")[-1] != "Random":
            return
    elif node.type == "member_access_expression":
        if node_text(node, src).replace(" ", "") not in {"Random.Shared", "System.Random.Shared"}:
            return
    else:
        return
    stmt = enclosing(node, {"local_declaration_statement", "expression_statement", "return_statement",
                            "field_declaration", "arrow_expression_clause", "property_declaration"})
    context = " ".join(filter(None, [enclosing_member_name(node, src), node_text(stmt, src) if stmt is not None else ""]))
    if RANDOM_BENIGN_RE.search(context) or not RANDOM_SECURITY_RE.search(context):
        return
    out.append(make_finding(
        "INSECURE_RANDOM", line_of(node), severity=RULE_SEVERITY["INSECURE_RANDOM"],
        source=f"System.Random in '{short(enclosing_member_name(node, src) or 'member', 40)}'",
        guard="non-cryptographic PRNG used for a secret/token value",
        sink="security token / secret generation",
        reason=("System.Random output is predictable from a few samples, so generated tokens, codes or passwords "
                "can be guessed. Use RandomNumberGenerator.GetBytes / GetInt32."),
    ))


RANDOM_USE_RE = re.compile(r"\bnew\s+(?:System\.)?Random\s*\(|\bRandom\.Shared\b")


def _random_helpers(ctx: dict, src: bytes) -> set[str]:
    """Same-file methods that draw from System.Random and return a string (per file, cached)."""
    if "_random_helpers" not in ctx:
        names = set()
        for name, decls in ctx["taint"].methods.items():
            for m in decls:
                ret = m.child_by_field_name("returns") or m.child_by_field_name("type")
                body = node_text(m, src)
                if ret is not None and node_text(ret, src) in {"string", "String", "char[]", "byte[]"} and \
                        RANDOM_USE_RE.search(body) and not RANDOM_BENIGN_RE.search(name):
                    names.add(name)
        ctx["_random_helpers"] = names
    return ctx["_random_helpers"]


def rule_insecure_random_call(node, src: bytes, ctx: dict, out: list):
    """`string password = MakeRandomString(10)` where the same-file helper builds the value with System.Random
    and the variable that receives it is a secret (password, token, key, code...)."""
    _, name = invocation_name(node, src)
    if name not in _random_helpers(ctx, src):
        return
    par = node.parent
    target = None
    if par is not None and par.type == "equals_value_clause":
        par = par.parent
    if par is not None and par.type == "variable_declarator":
        target = par.child_by_field_name("name") or next((c for c in par.children if c.type == "identifier"), None)
    elif par is not None and par.type == "assignment_expression":
        target = par.child_by_field_name("left")
    if target is None:
        return
    tname = node_text(target, src).split(".")[-1]
    if not RANDOM_SECURITY_RE.search(tname) or RANDOM_BENIGN_RE.search(tname):
        return
    out.append(make_finding(
        "INSECURE_RANDOM", line_of(node), severity=RULE_SEVERITY["INSECURE_RANDOM"],
        source=f"{name}() builds '{tname}' with System.Random",
        guard="non-cryptographic PRNG used for a secret/token value",
        sink="security token / secret generation",
        reason=("System.Random output is predictable from a few samples, so generated tokens, codes or passwords "
                "can be guessed. Use RandomNumberGenerator.GetBytes / GetInt32."),
    ))


RANDOM_DRAWS = {"Next", "NextBytes", "NextInt64", "NextDouble", "NextSingle"}


def _random_members(cls, src: bytes) -> set[str]:
    """Names of fields/properties of this class that hold a System.Random (`private readonly Random _rng = new();`)."""
    names: set[str] = set()
    body = cls.child_by_field_name("body")
    for m in (body.children if body is not None else []):
        txt = node_text(m, src)
        if m.type == "field_declaration":
            decl = next((c for c in m.children if c.type == "variable_declaration"), None)
            t = decl.child_by_field_name("type") if decl is not None else None
            typed = t is not None and node_text(t, src).split(".")[-1] == "Random"
            for d in (decl.children if decl is not None else []):
                if d.type == "variable_declarator":
                    nm = d.child_by_field_name("name") or d.children[0]
                    if typed or re.search(r"\bnew\s+Random\b|\bRandom\.Shared\b", node_text(d, src)):
                        names.add(node_text(nm, src))
        elif m.type == "property_declaration":
            t = m.child_by_field_name("type")
            nm = m.child_by_field_name("name")
            if nm is not None and ((t is not None and node_text(t, src).split(".")[-1] == "Random")
                                   or re.search(r"=>?\s*(?:new\s+Random\b|Random\.Shared\b)", txt)):
                names.add(node_text(nm, src))
    return names


def rule_insecure_random_member(node, src: bytes, ctx: dict, out: list):
    """`_rng.Next(..)` where `_rng` is a Random field, drawn inside a token/secret-named member (the `new Random()`
    is declared elsewhere, so rule_insecure_random never sees the security context)."""
    recv, name = invocation_name(node, src)
    if name not in RANDOM_DRAWS or not recv or "." in recv.replace("this.", ""):
        return
    cls = enclosing(node, {"class_declaration", "struct_declaration"})
    if cls is None:
        return
    cache = ctx.setdefault("_random_members", {})
    members = cache.get(cls.id)
    if members is None:
        members = cache[cls.id] = _random_members(cls, src)
    if recv.replace("this.", "") not in members:
        return
    stmt = enclosing(node, {"local_declaration_statement", "expression_statement", "return_statement",
                            "arrow_expression_clause"})
    context = " ".join(filter(None, [enclosing_member_name(node, src), node_text(stmt, src) if stmt is not None else ""]))
    if RANDOM_BENIGN_RE.search(context) or not RANDOM_SECURITY_RE.search(context):
        return
    out.append(make_finding(
        "INSECURE_RANDOM", line_of(node), severity=RULE_SEVERITY["INSECURE_RANDOM"],
        source=f"System.Random ({recv}.{name}) in '{short(enclosing_member_name(node, src) or 'member', 40)}'",
        guard="non-cryptographic PRNG used for a secret/token value",
        sink="security token / secret generation",
        reason=("System.Random output is predictable from a few samples, so generated tokens, codes or passwords "
                "can be guessed. Use RandomNumberGenerator.GetBytes / GetInt32."),
    ))


def rule_cors_permissive(node, src: bytes, ctx: dict, out: list):
    if node.type != "invocation_expression":
        return
    _, name = invocation_name(node, src)
    if name != "AllowCredentials":
        return
    scope = enclosing(node, {"lambda_expression", "expression_statement", "local_declaration_statement",
                             "arrow_expression_clause"})
    txt = node_text(scope, src) if scope is not None else node_text(node, src)
    compact = txt.replace(" ", "")
    if "AllowAnyOrigin()" in compact or re.search(r"SetIsOriginAllowed\((?:\w+|_)=>true\)", compact):
        out.append(make_finding(
            "CORS_PERMISSIVE", line_of(node), severity=RULE_SEVERITY["CORS_PERMISSIVE"],
            source="CORS policy: any origin + AllowCredentials()",
            guard="credentials allowed for every origin",
            sink="cross-origin authenticated requests",
            reason=("Any website can make credentialed requests to this API from a victim's browser and read the "
                    "responses. List the trusted origins explicitly with WithOrigins(...)."),
        ))


def run(node, src: bytes, ctx: dict, out: list, hints: dict):
    t = node.type
    if t in {"invocation_expression", "object_creation_expression", "assignment_expression"} and hints["http"]:
        rule_ssrf(node, src, ctx, out)
    if t in {"invocation_expression", "object_creation_expression", "assignment_expression"} and hints["redirect"]:
        rule_open_redirect(node, src, ctx, out)
    if t in {"invocation_expression", "object_creation_expression", "cast_expression"} and hints["html"]:
        rule_xss_raw_html(node, src, ctx, out)
    if t == "assignment_expression":
        if hints["xml"]:
            rule_xxe(node, src, ctx, out)
        if hints["cert"]:
            rule_cert_validation(node, src, ctx, out)
        if hints["jwt"]:
            rule_jwt_validation(node, src, ctx, out)
    if t == "member_access_expression":
        if hints["cert"]:
            rule_cert_validation(node, src, ctx, out)
        if hints["random"]:
            rule_insecure_random(node, src, ctx, out)
    if t == "object_creation_expression" and hints["random"]:
        rule_insecure_random(node, src, ctx, out)
    if t == "invocation_expression" and hints["random"]:
        rule_insecure_random_member(node, src, ctx, out)
        rule_insecure_random_call(node, src, ctx, out)
    if t == "invocation_expression" and hints["cors"]:
        rule_cors_permissive(node, src, ctx, out)


def hints_for(code: str) -> dict:
    return {
        "http": any(k in code for k in ("Http", "WebClient", "WebRequest", "BaseAddress")),
        "redirect": "Redirect" in code,
        "html": any(k in code for k in ("Html", "MarkupString", "text/html", "Response")),
        "xml": any(k in code for k in ("DtdProcessing", "XmlResolver", "ProhibitDtd")),
        "cert": "Certificate" in code,
        "jwt": any(k in code for k in ("TokenValidationParameters", "SignatureValidator", "RequireSignedTokens",
                                       "ValidateLifetime", "ValidateIssuerSigningKey", "RequireExpirationTime")),
        "random": "Random" in code,
        "cors": "AllowCredentials" in code,
    }
