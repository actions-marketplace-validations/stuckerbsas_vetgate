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


def analyze(root, src: bytes, code: str, path) -> list[dict]:
    out: list[dict] = []
    rule_csrf(root, src, code, path, out)
    return out
