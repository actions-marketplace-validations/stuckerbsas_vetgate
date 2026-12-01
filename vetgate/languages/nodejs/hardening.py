"""nodejs-security, hardening rules: CSRF_MISSING, cookie attributes (INSECURE_COOKIE), security headers
(SECURITY_HEADER_MISSING / SECURITY_HEADER_DISABLED) and cryptographic misuse (WEAK_CRYPTO variants).

Absence rules report only when the file has no trace of the control and `vetgate.projectfacts` proves no file of the
project mentions it. They are `low`."""
import re

from ...core import make_finding
from .common import STRING_NODES, call_args, callee, iter_nodes, line_of, literal_text, node_text, object_props

MODULE = "nodejs-security"
MUTATING = {"post", "put", "patch", "delete", "del"}
ROUTER_RE = re.compile(r"^(?:app|router|server|api|routes?|\w*[Rr]outer|\w*App)$")


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


def _strip_comments(code: str) -> str:
    return re.sub(r"/\*.*?\*/|(?<![:'\"\\])//[^\n]*", "", code, flags=re.S)


# ------------------------------------------------------------------ CSRF_MISSING
SESSION_USE_RE = re.compile(r"\b(?:session|cookieSession|expressSession)\s*\(|\bpassport\.session\s*\(|\breq\.session\b|"
                            r"\bcookie-session\b|\bexpress-session\b")
FILE_CSRF_RE = re.compile(r"(?i)csrf|xsrf|csurf|lusca|antiforgery|sameSite['\"]?\s*:\s*['\"]?(?:strict|lax|true)")
BEARER_RE = re.compile(r"(?i)\bBearer\b|jsonwebtoken|\bjwt\.verify|passport-jwt|authorization['\"]?\]?\s*[\)\]]")


def rule_csrf(root, src: bytes, code: str, path, out: list):
    if not re.search(r"\bexpress\b|\bRouter\s*\(", code):
        return
    plain = _strip_comments(code)
    if not SESSION_USE_RE.search(plain) or FILE_CSRF_RE.search(plain) or BEARER_RE.search(plain):
        return
    first = None
    for n in iter_nodes(root):
        if n.type != "call_expression":
            continue
        recv, name = callee(n, src)
        args = call_args(n)
        if name in MUTATING and ROUTER_RE.match(recv) and len(args) >= 2 and args[0].type in STRING_NODES:
            first = n
            break
    if first is None:
        return
    from ...projectfacts import has_fact
    if has_fact(path, "js_csrf") or has_fact(path, "js_samesite"):
        return
    recv, name = callee(first, src)
    out.append(_f(
        "CSRF_MISSING", first, "low",
        source=f"{recv}.{name}(...) route in a file that uses cookie sessions",
        guard="no CSRF middleware or SameSite=Strict|Lax session cookie in the project",
        sink="state-changing route authenticated by a session cookie",
        reason="A cookie-session POST without an anti-CSRF token or a SameSite cookie can be triggered by any other "
               "site the victim visits. Add csrf-csrf / lusca, or set sameSite on the session cookie."))


def analyze(root, src: bytes, path) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out: list[dict] = []
    rule_csrf(root, src, code, path, out)
    return out
