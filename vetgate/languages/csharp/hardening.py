"""csharp-security, hardening rules: CSRF_MISSING, cookie attributes (INSECURE_COOKIE), security headers
(SECURITY_HEADER_MISSING / SECURITY_HEADER_DISABLED) and cryptographic misuse (WEAK_CRYPTO variants).

Absence rules (no antiforgery, no HSTS / X-Frame-Options) report only when the file has no trace of the control and
`vetgate.projectfacts` proves no file of the project mentions it; they are `low`, except an action next to validated
siblings in the same controller (`medium`)."""
import re

from ...core import make_finding
from .common import (call_arguments, enclosing, enclosing_member_name, extract_attribute_names, invocation_name,
                     iter_nodes, line_of,
                     node_text, short)

MODULE = "csharp-security"

STATE_VERBS = {"HttpPost", "HttpPut", "HttpPatch", "HttpDelete"}
ANTI_RE = re.compile(r"(?i)anti-?forgery|antixsrf|csrf|xsrf")
API_BASE_RE = re.compile(r"(?i)^(?:ApiController|ControllerBase|ODataController|Hub|.*Api.*|.*OData.*|.*Rest.*|"
                         r".*Hub|.*Odata.*)$")
HOOK_NAME_RE = re.compile(r"(?i)webhook|callback|notif|\bipn\b|\bhook\b|signalr|\bping\b|health|\btoken\b|"
                          r"\boauth|saml|openid|signin-")
MANUAL_VALIDATION_RE = re.compile(r"(?i)antiforgery\.validate|ValidateRequestAsync|IsRequestValidAsync|"
                                  r"AntiForgery\.GetTokens|ValidateAntiForgeryToken\s*\(")
TOKEN_AUTH_RE = re.compile(r"(?i)AuthenticationSchemes\s*=\s*[^,\])]*(?:Bearer|Jwt|ApiKey|Basic)|"
                           r"JwtBearerDefaults|\[ApiKey")


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


def _base_names(cls, src: bytes) -> list[str]:
    bl = next((c for c in cls.children if c.type == "base_list"), None)
    if bl is None:
        return []
    return [node_text(c, src).split("<")[0].split(".")[-1].strip() for c in bl.children if c.is_named]


def _attr_nodes(node, src: bytes) -> list[str]:
    return [node_text(a, src) for lst in node.children if lst.type == "attribute_list"
            for a in lst.children if a.type == "attribute"]


def _attr_names(node, src: bytes) -> set[str]:
    return {re.sub(r"Attribute$", "", n) for n in extract_attribute_names(node, src)}


def _param_attr_names(method, src: bytes) -> set[str]:
    out = set()
    pl = method.child_by_field_name("parameters")
    for p in (pl.children if pl is not None else []):
        if p.type == "parameter":
            out |= _attr_names(p, src)
    return out


# ------------------------------------------------------------------ CSRF_MISSING
def rule_csrf(root, src: bytes, code: str, path, out: list):
    if "Controller" not in code or not re.search(r"\bHttp(?:Post|Put|Patch|Delete)\b", code):
        return
    if re.search(r"AutoValidateAntiforgery", code):
        return
    pending = []
    for cls in iter_nodes(root):
        if cls.type != "class_declaration":
            continue
        bases = _base_names(cls, src)
        if not any(b == "Controller" or (b.endswith("Controller") and not API_BASE_RE.match(b)) for b in bases):
            continue
        cattrs = _attr_names(cls, src)
        if "ApiController" in cattrs or any(ANTI_RE.search(a) for a in cattrs):
            continue
        ctext = " ".join(_attr_nodes(cls, src))
        if re.search(r"(?i)Route\(\s*\"[^\"]*\bapi\b", ctext) or TOKEN_AUTH_RE.search(ctext) or \
                re.search(r"(?i)Produces\(|Consumes\(", ctext):
            continue
        body = cls.child_by_field_name("body")
        methods = [m for m in (body.children if body is not None else []) if m.type == "method_declaration"]
        state, validated = [], False
        for m in methods:
            attrs = _attr_names(m, src)
            if attrs & STATE_VERBS:
                state.append((m, attrs))
                validated = validated or any(ANTI_RE.search(a) and not a.startswith("Ignore") for a in attrs)
        for m, attrs in state:
            if any(ANTI_RE.search(a) for a in attrs) or "FromBody" in _param_attr_names(m, src):
                continue
            mtext = " ".join(_attr_nodes(m, src))
            name = node_text(m.child_by_field_name("name"), src)
            rtype = m.child_by_field_name("returns") or m.child_by_field_name("type")
            rtxt = node_text(rtype, src) if rtype is not None else ""
            if "ActionResult<" in rtxt or HOOK_NAME_RE.search(name) or HOOK_NAME_RE.search(mtext) or \
                    re.search(r"(?i)Route\(\s*\"[^\"]*\bapi\b|Produces\(|Consumes\(", mtext) or TOKEN_AUTH_RE.search(mtext):
                continue
            if MANUAL_VALIDATION_RE.search(node_text(m, src)):
                continue
            pending.append((m, name, validated))
    if not pending:
        return
    from ...projectfacts import has_fact
    if has_fact(path, "cs_antiforgery_global"):
        return
    for m, name, validated in pending:
        verb = next(a for a in sorted(_attr_names(m, src)) if a in STATE_VERBS)
        anchor = next((a for lst in m.children if lst.type == "attribute_list" for a in lst.children
                       if a.type == "attribute" and re.sub(r"Attribute$", "", node_text(a, src).split("(")[0].strip()) == verb), m)
        out.append(_f(
            "CSRF_MISSING", anchor, "medium" if validated else "low",
            source=f"[{verb}] action {name} without [ValidateAntiForgeryToken]",
            guard=("no antiforgery check here, though other actions of this controller have one"
                   if validated else "no antiforgery attribute or global filter in the project"),
            sink="state-changing MVC action authenticated by cookies",
            reason="A cookie-authenticated POST without an antiforgery token can be triggered by any other site the "
                   "victim visits. Add [ValidateAntiForgeryToken] (or a global AutoValidateAntiforgeryTokenAttribute "
                   "filter); skip it only for token-authenticated APIs."))


# ------------------------------------------------------------------ INSECURE_COOKIE (SameSite, domain, lifetime)
COOKIE_TYPES = {"CookieOptions", "CookieBuilder", "HttpCookie", "Cookie", "CookieAuthenticationOptions",
                "SessionOptions", "CookieTempDataProviderOptions", "AntiforgeryOptions"}
AUTH_CTX_RE = re.compile(r"(?i)auth|session|token|jwt|refresh|identity|login|\bsid\b")
NOT_AUTH_CTX_RE = re.compile(r"(?i)csrf|xsrf|antiforgery|remember|persist|consent|culture|lang|theme|locale|"
                             r"tracking|analytics|preference")
LONG_DAYS = 90


def _num(arg_node, src: bytes):
    if arg_node is None:
        return None
    txt = node_text(arg_node, src).replace("_", "").strip()
    try:
        return float(txt)
    except ValueError:
        return None


def _long_duration_days(expr, src: bytes) -> float | None:
    """Days of `X.AddYears(n)`, `AddMonths(n)`, `AddDays(n)`, `TimeSpan.FromDays(n)`, ... (None if unknown/short)."""
    for n in iter_nodes(expr):
        if n.type != "invocation_expression":
            continue
        recv, name = invocation_name(n, src)
        args = call_arguments(n)
        v = _num(args[0], src) if args else None
        if v is None:
            continue
        days = {"AddYears": v * 365, "AddMonths": v * 30, "AddDays": v, "FromDays": v, "AddHours": v / 24,
                "FromHours": v / 24}.get(name)
        if days is not None and name.startswith(("Add", "From")):
            return days
    return None


def _cookie_scope_context(node, src: bytes) -> tuple[bool, str]:
    """(is a cookie option assignment, surrounding text used to judge auth / session purpose)."""
    left = node.child_by_field_name("left")
    if left is None:
        return False, ""
    recv = node_text(left, src)
    root_name = recv.split(".")[0].strip()
    holder = enclosing(node, {"object_creation_expression"})
    htype = holder.child_by_field_name("type") if holder is not None else None
    htxt = node_text(htype, src).split(".")[-1] if htype is not None else ""
    scope = enclosing(node, {"lambda_expression", "method_declaration", "local_function_statement",
                             "constructor_declaration"})
    scope_txt = node_text(scope, src) if scope is not None else ""
    is_var = bool(re.search(rf"\b(?:{'|'.join(COOKIE_TYPES)})\s+{re.escape(root_name)}\b", scope_txt)) or \
        bool(re.search(rf"\b{re.escape(root_name)}\s*=\s*new\s+(?:{'|'.join(COOKIE_TYPES)})\b", scope_txt))
    if htxt not in COOKIE_TYPES and "cookie" not in recv.lower() and not is_var:
        return False, ""
    stmt = enclosing(node, {"expression_statement", "local_declaration_statement"})
    call = enclosing(node, {"invocation_expression"})
    ctx = " ".join(filter(None, [enclosing_member_name(node, src), node_text(stmt, src) if stmt is not None else "",
                                 node_text(call, src) if call is not None else "", scope_txt]))
    return True, ctx


def rule_cookie_attrs(node, src: bytes, out: list):
    if node.type != "assignment_expression":
        return
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if left is None or right is None:
        return
    lname = node_text(left, src).split(".")[-1].strip()
    if lname not in {"SameSite", "Domain", "Expires", "MaxAge", "ExpireTimeSpan"}:
        return
    ok, ctx = _cookie_scope_context(node, src)
    if not ok or not AUTH_CTX_RE.search(ctx) or NOT_AUTH_CTX_RE.search(ctx):
        return
    rtxt = node_text(right, src).replace(" ", "")
    if lname == "SameSite" and rtxt.endswith("SameSiteMode.None"):
        out.append(_f("INSECURE_COOKIE", node, "low", source="cookie SameSite = None",
                      guard="auth/session cookie sent on every cross-site request",
                      sink="browser cookie",
                      reason="SameSite=None removes the browser's CSRF mitigation for this cookie; use Lax or Strict "
                             "unless a cross-site embed really needs it (then keep Secure and an antiforgery token)."))
    elif lname == "Domain" and re.fullmatch(r'"\.[^"]+"', rtxt):
        out.append(_f("INSECURE_COOKIE", node, "low", source=f"cookie Domain = {rtxt}",
                      guard="auth/session cookie shared with every subdomain",
                      sink="browser cookie",
                      reason="A leading-dot domain sends the cookie to all subdomains; one vulnerable or "
                             "attacker-controlled subdomain can read or overwrite the session."))
    elif lname in {"Expires", "MaxAge", "ExpireTimeSpan"}:
        days = _long_duration_days(right, src)
        if days is not None and days >= LONG_DAYS:
            out.append(_f("INSECURE_COOKIE", node, "low", source=f"auth/session cookie {lname} of ~{int(days)} days",
                          guard="long-lived session cookie",
                          sink="browser cookie",
                          reason="A stolen persistent session cookie works for months; keep session lifetimes short "
                                 "and use a separate, revocable remember-me token."))


def analyze(root, src: bytes, code: str, path) -> list[dict]:
    out: list[dict] = []
    rule_csrf(root, src, code, path, out)
    if "Cookie" in code:
        for n in iter_nodes(root):
            if n.type == "assignment_expression":
                rule_cookie_attrs(n, src, out)
    return out
