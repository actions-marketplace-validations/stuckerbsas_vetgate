"""php-security, hardening rules: CSRF_MISSING (Laravel / Blade), cookie attributes (INSECURE_COOKIE),
cryptographic misuse (WEAK_CRYPTO variants)."""
import re

from ...core import make_finding, short
from .common import CALL_TYPES, call_args, call_name, iter_nodes, line_of, node_text, string_value

MODULE = "php-security"


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


def _arr_values(arr, src) -> list[str | None]:
    """String values of a literal array (None for non-literals)."""
    out = []
    if arr is None or arr.type != "array_creation_expression":
        return out
    for el in arr.named_children:
        if el.type == "array_element_initializer" and el.named_children:
            out.append(string_value(el.named_children[-1], src))
    return out


# ------------------------------------------------------------------ CSRF_MISSING
CSRF_NAME_RE = re.compile(r"(?i)csrf|PreventRequestForgery|VerifyCsrfToken|ValidateCsrfToken")
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form\s*>", re.I | re.S)
FORM_METHOD_RE = re.compile(r"""(?i)\bmethod\s*=\s*["']?\s*(post|put|patch|delete)\b""")
FORM_TOKEN_RE = re.compile(r"(?i)@csrf\b|csrf_field\s*\(|csrf_token\s*\(|name\s*=\s*[\"']_token[\"']|"
                           r"[\"']_token[\"']|csrf|xsrf|antiforgery")
FORM_OPAQUE_RE = re.compile(r"(?i)@include|@component|@livewire|<x-|<livewire:|@stack|@yield|@slot|\bwire:|\bhx-|"
                            r"\bx-data|@submit|v-on:|@click|\{\{\s*\$slot|Form::|\bonsubmit|\bcomponent\s*=|"
                            r"ajax|\bdata-(?:remote|turbo|controller|action|ajax)|\bv-|\b:action\b|\bjs-")
SSO_ROUTE_RE = re.compile(r"(?i)['\"][^'\"]*(?:saml|acs\b|oidc|oauth|sso|webhook|callback|notify|ipn|hook|stripe|"
                          r"paypal|twilio|mailgun|sendgrid|postmark|github|slack)[^'\"]*['\"]")
FORM_EXTERNAL_RE = re.compile(r"""(?i)\baction\s*=\s*["']\s*(?:https?:)?//""")


def analyze_blade(text: str) -> list[dict]:
    out = []
    no_comments = re.sub(r"\{\{--.*?--\}\}", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    for m in FORM_RE.finditer(no_comments):
        attrs, body = m.group(1), m.group(2)
        if not FORM_METHOD_RE.search(attrs) or FORM_EXTERNAL_RE.search(attrs):
            continue
        if FORM_TOKEN_RE.search(attrs + body) or FORM_OPAQUE_RE.search(attrs + body):
            continue
        line = no_comments.count("\n", 0, m.start()) + 1
        f = make_finding("CSRF_MISSING", line, severity="low",
                         source=short(f"<form{attrs}>", 70),
                         guard="no @csrf / csrf_field() / _token field inside the form",
                         sink="state-changing form submitted with the session cookie",
                         reason="Laravel rejects a POST form without a token (419) unless the route is excluded from "
                                "VerifyCsrfToken; a form that works without @csrf means the route is open to CSRF.")
        f["module"] = MODULE
        out.append(f)
    return out


def _csrf_laravel(root, src, code, out):
    if not CSRF_NAME_RE.search(code):
        return
    for n in iter_nodes(root):
        if n.type == "property_declaration":
            for pe in n.named_children:
                if pe.type != "property_element":
                    continue
                var = next((c for c in pe.named_children if c.type == "variable_name"), None)
                arr = next((c for c in pe.named_children if c.type == "array_creation_expression"), None)
                if var is not None and node_text(var, src) == "$except" and "*" in _arr_values(arr, src):
                    out.append(_f("CSRF_MISSING", pe, "medium", source="VerifyCsrfToken::$except contains '*'",
                                  guard="CSRF validation excluded for every route",
                                  sink="all state-changing web routes",
                                  reason="'*' in the except list turns CSRF protection off for the whole application; "
                                         "list only the webhook routes that cannot carry a token."))
        elif n.type in CALL_TYPES:
            recv, name = call_name(n, src)
            args = n.child_by_field_name("arguments")
            if name == "validateCsrfTokens" and args is not None:
                for a in args.named_children:
                    arr = next((c for c in a.named_children if c.type == "array_creation_expression"), None)
                    if arr is not None and "*" in _arr_values(arr, src):
                        out.append(_f("CSRF_MISSING", n, "medium", source="validateCsrfTokens(except: ['*'])",
                                      guard="CSRF validation excluded for every route",
                                      sink="all state-changing web routes",
                                      reason="'*' disables CSRF protection for the whole application."))
            elif name in {"withoutMiddleware", "withoutMiddlewareFor"} and \
                    CSRF_NAME_RE.search(node_text(args, src) if args is not None else "") and \
                    not SSO_ROUTE_RE.search(node_text(n, src)):
                out.append(_f("CSRF_MISSING", n, "low", source=short(node_text(n, src).split("->withoutMiddleware")[-1], 70),
                              guard="CSRF middleware removed from this route / group",
                              sink="state-changing route", reason="A route without the CSRF middleware accepts forged "
                              "cross-site requests; keep it unless the endpoint is a token-signed webhook."))


# ------------------------------------------------------------------ INSECURE_COOKIE (SameSite, domain, lifetime, ini)
LONG_SESSION_MINUTES = 43200  # 30 days
COOKIE_FN_NAMES = {"setcookie", "setrawcookie", "session_set_cookie_params"}
INI_COOKIE_RE = re.compile(r"(?i)^session\.cookie_(secure|httponly|samesite|domain)$")


def _is_session_config(path, code: str) -> bool:
    """Laravel config/session.php: by path, or by its shape (`driver`, `lifetime`, `cookie` and a flag key)."""
    if path is not None and path.name.lower() == "session.php" and path.parent.name.lower() == "config":
        return True
    if not re.search(r"\breturn\s*\[", code):
        return False
    keys = ("driver", "lifetime", "cookie")
    if not all(re.search(r"['\"]" + k + r"['\"]\s*=>", code) for k in keys):
        return False
    return bool(re.search(r"['\"](?:same_site|http_only|expire_on_close)['\"]\s*=>", code))


def _cookie_attrs(root, src, path, out):
    session_cfg = _is_session_config(path, src.decode('utf-8', errors='ignore'))
    for n in iter_nodes(root):
        if n.type == "array_element_initializer" and len(n.named_children) == 2:
            k = (string_value(n.named_children[0], src) or "").lower()
            v = n.named_children[1]
            val = (string_value(v, src) or "")
            holder_call = None
            p = n.parent
            while p is not None and holder_call is None and p.type != "program":
                if p.type in CALL_TYPES and call_name(p, src)[1].lower() in COOKIE_FN_NAMES:
                    holder_call = p
                p = p.parent
            if k in {"samesite", "same_site"} and val.lower() == "none" and (session_cfg or holder_call is not None):
                out.append(_f("INSECURE_COOKIE", n, "low", source="cookie SameSite => 'None'",
                              guard="session cookie sent on every cross-site request", sink="browser cookie",
                              reason="SameSite=None removes the browser's CSRF mitigation for the cookie; use 'lax' "
                                     "or 'strict' unless a cross-site embed really needs it."))
            elif session_cfg and k == "domain" and re.fullmatch(r"\.[\w.-]+\.\w+", val):
                out.append(_f("INSECURE_COOKIE", n, "low", source=f"session 'domain' => '{val}'",
                              guard="session cookie shared with every subdomain", sink="browser cookie",
                              reason="A leading-dot domain sends the session cookie to all subdomains; one vulnerable "
                                     "subdomain can read or overwrite the session."))
            elif session_cfg and k == "lifetime" and v.type == "integer":
                try:
                    mins = int(node_text(v, src).replace("_", ""))
                except ValueError:
                    continue
                if mins > LONG_SESSION_MINUTES:
                    out.append(_f("INSECURE_COOKIE", n, "low", source=f"session 'lifetime' => {mins} minutes",
                                  guard="long-lived session", sink="browser cookie / session store",
                                  reason="A stolen session stays valid for months; keep the lifetime short and use a "
                                         "revocable remember-me token."))
        elif n.type == "function_call_expression":
            recv, name = call_name(n, src)
            args = call_args(n)
            if name != "ini_set" or len(args) < 2:
                continue
            m = INI_COOKIE_RE.match(string_value(args[0], src) or "")
            if not m:
                continue
            what, val = m.group(1).lower(), (string_value(args[1], src) or node_text(args[1], src)).strip().lower()
            if what in {"secure", "httponly"} and val in {"0", "false", "off", "no", ""}:
                out.append(_f("INSECURE_COOKIE", n, "medium", source=f"ini_set('session.cookie_{what}', {val or 'empty'})",
                              guard=("session cookie sent over plain HTTP" if what == "secure"
                                     else "session cookie readable from JavaScript"),
                              sink="browser cookie",
                              reason="secure=0 leaks the session over HTTP; httponly=0 lets any XSS steal it."))
            elif what == "samesite" and val == "none":
                out.append(_f("INSECURE_COOKIE", n, "low", source="ini_set('session.cookie_samesite', 'None')",
                              guard="session cookie sent on every cross-site request", sink="browser cookie",
                              reason="SameSite=None removes the browser's CSRF mitigation for the session cookie."))
            elif what == "domain" and re.fullmatch(r"\.[\w.-]+\.\w+", val):
                out.append(_f("INSECURE_COOKIE", n, "low", source=f"ini_set('session.cookie_domain', '{val}')",
                              guard="session cookie shared with every subdomain", sink="browser cookie",
                              reason="A leading-dot domain sends the session cookie to all subdomains."))


def analyze(root, src: bytes, path) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out: list[dict] = []
    _csrf_laravel(root, src, code, out)
    if re.search(r"(?i)same_?site|ini_set|setcookie|session", code):
        _cookie_attrs(root, src, path, out)
    return out
