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
    app_file = bool(re.search(r"\bexpress\s*\(\s*\)", plain))  # the file that creates the app is the config file
    if has_fact(path, "js_csrf", app_file) or has_fact(path, "js_samesite", app_file):
        return
    recv, name = callee(first, src)
    out.append(_f(
        "CSRF_MISSING", first, "low",
        source=f"{recv}.{name}(...) route in a file that uses cookie sessions",
        guard="no CSRF middleware or SameSite=Strict|Lax session cookie in the project",
        sink="state-changing route authenticated by a session cookie",
        reason="A cookie-session POST without an anti-CSRF token or a SameSite cookie can be triggered by any other "
               "site the victim visits. Add csrf-csrf / lusca, or set sameSite on the session cookie."))


# ------------------------------------------------------------------ INSECURE_COOKIE (SameSite, domain, lifetime)
SESSION_CALLS = {"session", "cookieSession", "expressSession", "cookieParser", "iron-session", "withIronSession",
                 "sessionMiddleware", "fastifySession"}
COOKIE_SET_CALLS = {"cookie", "setCookie", "serialize"}
AUTH_NAME_RE = re.compile(r"(?i)sess|sid\b|token|auth|jwt|login|refresh|identity|connect\.sid")
NOT_AUTH_NAME_RE = re.compile(r"(?i)csrf|xsrf|remember|persist|consent|theme|lang|locale|tracking|analytics|pref")
DAY_MS = 86_400_000
LONG_COOKIE_DAYS = 30


def _const_number(expr, src: bytes):
    """Value of a numeric literal / product / sum of literals (`1000 * 60 * 60 * 24 * 365`); None otherwise."""
    if expr is None:
        return None
    t = expr.type
    if t == "number":
        try:
            return float(node_text(expr, src).replace("_", ""))
        except ValueError:
            return None
    if t == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        return _const_number(inner[0], src) if inner else None
    if t == "binary_expression":
        a = _const_number(expr.child_by_field_name("left"), src)
        b = _const_number(expr.child_by_field_name("right"), src)
        op = node_text(expr.child_by_field_name("operator"), src)
        if a is None or b is None:
            return None
        return {"*": a * b, "+": a + b, "-": a - b}.get(op)
    return None


def _cookie_call_context(node, src: bytes):
    """(kind, name-text) of the session()/cookieSession()/res.cookie() call holding this object, else None."""
    cur = node.parent
    while cur is not None:
        if cur.type == "call_expression":
            recv, name = callee(cur, src)
            args = call_args(cur)
            if name in {"session", "cookieSession", "expressSession"}:
                opts = object_props(args[0], src) if args else {}
                nm = opts.get("name")
                return "session", literal_text(nm, src) if nm is not None else "connect.sid"
            if name in COOKIE_SET_CALLS and (name != "cookie" or re.fullmatch(r"(?:res|reply|response|ctx\.cookies|cookies)", recv)
                                             or recv.endswith(".res")):
                first = args[0] if args else None
                return "cookie", literal_text(first, src) if first is not None and first.type in STRING_NODES else ""
        if cur.type in {"function_declaration", "program"}:
            return None
        cur = cur.parent
    return None


def rule_cookie_attrs(node, src: bytes, out: list):
    if node.type != "pair":
        return
    key = node_text(node.child_by_field_name("key"), src).strip("'\"")
    if key not in {"sameSite", "domain", "maxAge"}:
        return
    val = node.child_by_field_name("value")
    if val is None:
        return
    ctx = _cookie_call_context(node, src)
    if ctx is None:
        return
    kind, cname = ctx
    if kind == "cookie" and (not AUTH_NAME_RE.search(cname) or NOT_AUTH_NAME_RE.search(cname)):
        return
    if NOT_AUTH_NAME_RE.search(cname):
        return
    if key == "sameSite" and val.type in STRING_NODES and literal_text(val, src).lower() == "none":
        out.append(_f("INSECURE_COOKIE", node, "low", source="session cookie sameSite: 'none'",
                      guard="session cookie sent on every cross-site request",
                      sink="browser cookie",
                      reason="SameSite=None removes the browser's CSRF mitigation for the session cookie; use 'lax' or "
                             "'strict' unless a cross-site embed really needs it (then add a CSRF token)."))
    elif key == "domain" and val.type in STRING_NODES and re.fullmatch(r"\.[\w.-]+\.\w+", literal_text(val, src)):
        out.append(_f("INSECURE_COOKIE", node, "low", source=f"session cookie domain: '{literal_text(val, src)}'",
                      guard="session cookie shared with every subdomain",
                      sink="browser cookie",
                      reason="A leading-dot domain sends the cookie to all subdomains; one vulnerable or "
                             "attacker-controlled subdomain can read or overwrite the session."))
    elif key == "maxAge":
        ms = _const_number(val, src)
        if ms is not None and ms > LONG_COOKIE_DAYS * DAY_MS:
            out.append(_f("INSECURE_COOKIE", node, "low", source=f"session cookie maxAge of ~{int(ms / DAY_MS)} days",
                          guard="long-lived session cookie",
                          sink="browser cookie",
                          reason="A stolen persistent session cookie works for months; keep session lifetimes short "
                                 "and use a separate, revocable remember-me token."))


# ------------------------------------------------------------------ SECURITY_HEADER_MISSING / SECURITY_HEADER_DISABLED
HELMET_OFF = {"frameguard": "clickjacking protection (X-Frame-Options)", "hsts": "HTTPS enforcement (HSTS)",
              "noSniff": "MIME sniffing protection"}  # contentSecurityPolicy: false is usually a custom CSP elsewhere
DEV_GUARD_RE = re.compile(r"(?i)NODE_ENV|isDev|development|isProd|isProduction|process\.env|config\.")
HTML_EVIDENCE_RE = re.compile(r"\bres\.(?:render|sendFile)\s*\(|\bexpress\.static\s*\(|['\"]view engine['\"]|"
                              r"\.useStaticAssets\s*\(|\.setViewEngine\s*\(|\.engine\s*\(")
XFO_RE = re.compile(r"(?i)x-frame-options|frame-ancestors|frameguard|helmet|lusca|xframe")
HSTS_RE = re.compile(r"(?i)strict-transport-security|\bhsts\b|helmet|lusca")


def _first(root, src, pred):
    for n in iter_nodes(root):
        if pred(n):
            return n
    return None


def rule_headers_missing(root, src: bytes, code: str, path, out: list):
    plain = _strip_comments(code)
    from ...projectfacts import has_fact
    is_express = bool(re.search(r"\bexpress\s*\(\s*\)|NestFactory\s*\.\s*create\s*\(", plain))
    if is_express and HTML_EVIDENCE_RE.search(plain) and not XFO_RE.search(plain) and \
            not has_fact(path, "headers_xfo", True):
        anchor = _first(root, src, lambda n: n.type == "call_expression" and
                        re.fullmatch(r"express|NestFactory\.create", node_text(n.child_by_field_name("function"), src) or "")) or root
        out.append(_f("SECURITY_HEADER_MISSING", anchor, "low", source="X-Frame-Options / frame-ancestors never set",
                      guard="no helmet, frameguard or X-Frame-Options header anywhere in the project",
                      sink="pages served by this app",
                      reason="Without a framing policy any site can embed the pages in an iframe and trick users into "
                             "clicking (clickjacking). Use helmet() or set X-Frame-Options / CSP frame-ancestors."))
    if re.search(r"\bhttps\s*\.\s*createServer\s*\(", plain) and not HSTS_RE.search(plain) and \
            not has_fact(path, "headers_hsts", True):
        anchor = _first(root, src, lambda n: n.type == "call_expression" and
                        re.search(r"https\.createServer$", node_text(n.child_by_field_name("function"), src) or "")) or root
        out.append(_f("SECURITY_HEADER_MISSING", anchor, "low", source="HTTPS server without Strict-Transport-Security",
                      guard="no helmet.hsts() or Strict-Transport-Security header anywhere in the project",
                      sink="first plain-HTTP request of every browser",
                      reason="An app that terminates TLS itself should tell browsers to stay on HTTPS (HSTS), or "
                             "SSL stripping works on the first visit. Use helmet() or set the header."))


def rule_headers_disabled(node, src: bytes, out: list):
    if node.type == "pair":
        key = node_text(node.child_by_field_name("key"), src).strip("'\"")
        val = node.child_by_field_name("value")
        if val is None:
            return
        parent_call = node.parent.parent if node.parent is not None and node.parent.parent is not None else None
        if key in HELMET_OFF and node_text(val, src).strip() == "false" and parent_call is not None and \
                parent_call.type == "arguments" and parent_call.parent is not None and \
                parent_call.parent.type == "call_expression":
            recv, name = callee(parent_call.parent, src)
            if (name == "helmet" and not recv) or (recv == "helmet" and name == "helmet"):
                cond = node.parent
                while cond is not None and cond.type not in {"ternary_expression", "if_statement", "program"}:
                    cond = cond.parent
                if cond is not None and cond.type != "program" and DEV_GUARD_RE.search(node_text(cond, src)[:200]):
                    return
                out.append(_f("SECURITY_HEADER_DISABLED", node, "low", source=f"helmet({{ {key}: false }})",
                              guard=f"{HELMET_OFF[key]} switched off", sink="HTTP responses",
                              reason="helmet's default is the safe setting; turning it off removes a browser "
                                     "protection for every response. Configure it instead of disabling it."))
    elif node.type == "call_expression":
        recv, name = callee(node, src)
        args = call_args(node)
        if name in {"setHeader", "header", "set", "append", "writeHead"} and len(args) >= 2 and \
                args[0].type == "string" and re.fullmatch(r"(?i)x-frame-options", literal_text(args[0], src)) and \
                args[1].type == "string" and re.fullmatch(r"(?i)allowall|allow-from\s+\*", literal_text(args[1], src).strip()):
            out.append(_f("SECURITY_HEADER_DISABLED", node, "low", source=f"X-Frame-Options: {literal_text(args[1], src)}",
                          guard="framing allowed from any origin (ALLOWALL is not a valid value, browsers ignore it)",
                          sink="HTTP response",
                          reason="The page can be framed by any site. If embedding is intended, list the origins in a "
                                 "CSP frame-ancestors directive instead."))
        elif name in {"removeHeader", "unset"} and args and args[0].type == "string" and \
                re.fullmatch(r"(?i)x-frame-options|strict-transport-security", literal_text(args[0], src)):
            out.append(_f("SECURITY_HEADER_DISABLED", node, "low", source=f"{name}('{literal_text(args[0], src)}')",
                          guard="security header stripped from the response", sink="HTTP response",
                          reason="Removing the header turns off a browser protection (clickjacking / HTTPS "
                                 "enforcement) for every response that passes here."))


# ------------------------------------------------------------------ WEAK_CRYPTO variants
CIPHER_IV_FNS = {"createCipheriv", "createDecipheriv"}
CIPHER_OLD_FNS = {"createCipher", "createDecipher"}
KEYGEN_FNS = {"generateKeyPair", "generateKeyPairSync"}
MIN_ASYM_BITS = 2048
MIN_TAG_BYTES = 12
ECB_ALG_RE = re.compile(r"(?i)(?:^|[-_/\s])ecb(?:$|[-_/\s])")
STATIC_BUFFER_FUNCS = {"alloc", "from", "allocUnsafe"}


def _is_int_list(arr, src: bytes) -> bool:
    return arr is not None and arr.type == "array" and bool([c for c in arr.named_children]) and \
        all(c.type == "number" for c in arr.named_children)


def _static_bytes(expr, src: bytes) -> bool:
    """string literal, Buffer.alloc(n), Buffer.from('lit' | [ints]), new Uint8Array(n | [ints])."""
    if expr is None:
        return False
    if expr.type == "string":
        return True
    if expr.type == "template_string":
        return not any(c.type == "template_substitution" for c in expr.children)
    if expr.type == "call_expression":
        recv, name = callee(expr, src)
        args = call_args(expr)
        if recv == "Buffer" and name == "alloc" and args and args[0].type == "number":
            return True  # zero-filled (a fill value is a constant too)
        if recv == "Buffer" and name == "from" and args:
            return args[0].type in {"string"} or _is_int_list(args[0], src) or \
                (args[0].type == "template_string" and _static_bytes(args[0], src))
    if expr.type == "new_expression":
        recv, name = callee(expr, src)
        args = call_args(expr)
        if name in {"Uint8Array", "Buffer"} and args and (args[0].type == "number" or _is_int_list(args[0], src)):
            return True
    return False


def _resolve_static_js(expr, src: bytes, root) -> bool:
    expr_ = expr
    if expr_ is None:
        return False
    if _static_bytes(expr_, src):
        return True
    if expr_.type != "identifier":
        return False
    name = node_text(expr_, src)
    decls, assigned, params = [], 0, 0
    for n in iter_nodes(root):
        if n.type == "variable_declarator":
            nm = n.child_by_field_name("name")
            if nm is not None and node_text(nm, src) == name:
                decls.append(n)
        elif n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            if left is not None and node_text(left, src) == name:
                assigned += 1
        elif n.type in {"required_parameter", "optional_parameter", "formal_parameters", "rest_pattern"}:
            if n.type == "formal_parameters":
                params += sum(1 for c in n.named_children if node_text(c, src).split(":")[0].strip() == name)
            elif n.type in {"required_parameter", "optional_parameter"} and node_text(n, src).split(":")[0].strip() == name:
                params += 1
    if len(decls) != 1 or assigned or params:
        return False
    return _static_bytes(decls[0].child_by_field_name("value"), src)


def rule_crypto(n, src: bytes, root, out: list):
    if n.type == "call_expression" or n.type == "new_expression":
        recv, name = callee(n, src)
        args = call_args(n)
        if n.type == "call_expression" and name in CIPHER_IV_FNS | CIPHER_OLD_FNS and args and args[0].type in STRING_NODES:
            alg = literal_text(args[0], src)
            is_forge = "forge" in recv.lower()
            if ECB_ALG_RE.search(alg) and not (name == "createCipheriv" and recv in {"", "crypto"}):  # that one: rule_weak_crypto
                out.append(_crypto_f(n, f"{name}('{alg}')", "ECB mode leaks plaintext patterns and is not authenticated",
                                     "symmetric encryption",
                                     "Equal plaintext blocks give equal ciphertext blocks, so structure is visible and "
                                     "blocks can be rearranged. Use aes-256-gcm with a random 12-byte IV."))
                return
            if name in CIPHER_IV_FNS and len(args) >= 3 and _resolve_static_js(args[2], src, root):
                out.append(_crypto_f(n, f"{name}('{alg}', key, <constant IV>)", "IV is the same for every message",
                                     "symmetric encryption",
                                     "A fixed IV makes CBC/CTR/GCM deterministic: equal plaintexts leak, and a repeated GCM "
                                     "nonce reveals the authentication key. Use crypto.randomBytes(16) per message and "
                                     "store it with the ciphertext."))
            if name in CIPHER_IV_FNS and "gcm" in alg.lower() and len(args) >= 4 and args[3].type == "object":
                tl = object_props(args[3], src).get("authTagLength")
                if tl is not None and tl.type == "number":
                    try:
                        v = int(float(node_text(tl, src)))
                    except ValueError:
                        v = None
                    if v is not None and v < MIN_TAG_BYTES:
                        out.append(_crypto_f(n, f"{name}('{alg}', ..., {{ authTagLength: {v} }})",
                                             f"authentication tag truncated to {v} bytes", "AES-GCM",
                                             "A short GCM tag makes forgery feasible (4 bytes: 2^32 attempts). Keep the "
                                             "default 16-byte tag (minimum 12)."))
        elif n.type == "call_expression" and name in KEYGEN_FNS and len(args) >= 2 and args[0].type == "string" and \
                literal_text(args[0], src).lower() in {"rsa", "dsa", "rsa-pss"} and args[1].type == "object":
            ml = object_props(args[1], src).get("modulusLength")
            if ml is not None and ml.type == "number" and float(node_text(ml, src).replace("_", "")) < MIN_ASYM_BITS:
                out.append(_crypto_f(n, f"{name}('{literal_text(args[0], src)}', {{ modulusLength: {node_text(ml, src)} }})",
                                     f"key shorter than {MIN_ASYM_BITS} bits", "asymmetric cryptography",
                                     "1024-bit and shorter RSA/DSA keys can be factored with modest resources; use at "
                                     "least 2048 bits."))
        elif n.type == "call_expression" and name in KEYGEN_FNS | {"generateKeyPair"} and recv.lower().endswith("rsa") and args:
            a0 = args[0]
            bits = None
            if a0.type == "number":
                bits = float(node_text(a0, src))
            elif a0.type == "object":
                b = object_props(a0, src).get("bits")
                bits = float(node_text(b, src)) if b is not None and b.type == "number" else None
            if bits is not None and bits < MIN_ASYM_BITS:
                out.append(_crypto_f(n, f"{recv}.{name}({int(bits)} bits)", f"key shorter than {MIN_ASYM_BITS} bits",
                                     "asymmetric cryptography",
                                     "1024-bit and shorter RSA keys can be factored with modest resources; use at least "
                                     "2048 bits."))
        elif n.type == "new_expression" and name == "NodeRSA" and args and args[0].type == "object":
            b = object_props(args[0], src).get("b")
            if b is not None and b.type == "number" and float(node_text(b, src)) < MIN_ASYM_BITS:
                out.append(_crypto_f(n, f"new NodeRSA({{ b: {node_text(b, src)} }})", f"key shorter than {MIN_ASYM_BITS} bits",
                                     "asymmetric cryptography", "Use at least 2048-bit RSA keys."))
        elif n.type == "call_expression" and name in {"publicEncrypt", "privateDecrypt"} and args and args[0].type == "object":
            pad = object_props(args[0], src).get("padding")
            if pad is not None and "RSA_PKCS1_PADDING" in node_text(pad, src):
                out.append(_crypto_f(n, f"{name}({{ padding: RSA_PKCS1_PADDING }})",
                                     "PKCS#1 v1.5 encryption padding allows padding-oracle (Bleichenbacher) attacks",
                                     "asymmetric encryption",
                                     "Use RSA_PKCS1_OAEP_PADDING with an oaepHash of sha256 (Node 20+ disables "
                                     "privateDecrypt with PKCS#1 v1.5 unless --security-revert is used)."))
        elif n.type == "call_expression" and name in {"encrypt", "decrypt"} and len(args) >= 2 and args[-1].type == "string" \
                and re.fullmatch(r"(?i)rsaes-pkcs1-v1_5", literal_text(args[-1], src)):
            out.append(_crypto_f(n, f"{name}(data, 'RSAES-PKCS1-V1_5')",
                                 "PKCS#1 v1.5 encryption padding allows padding-oracle (Bleichenbacher) attacks",
                                 "asymmetric encryption", "Use 'RSA-OAEP' (with sha256 as the hash)."))
    elif n.type == "pair":
        key = node_text(n.child_by_field_name("key"), src).strip("'\"")
        val = n.child_by_field_name("value")
        if val is None:
            return
        vtxt = node_text(val, src)
        if key == "mode" and re.search(r"\bmode\.ECB\b", vtxt):
            out.append(_crypto_f(n, "CryptoJS mode: ECB", "ECB mode leaks plaintext patterns and is not authenticated",
                                 "symmetric encryption",
                                 "Equal plaintext blocks give equal ciphertext blocks. Use an authenticated mode "
                                 "(AES-GCM via WebCrypto / node:crypto)."))
        elif key == "iv" and val.type == "call_expression" and callee(val, src)[1] == "parse" and \
                call_args(val) and call_args(val)[0].type == "string":
            out.append(_crypto_f(n, "iv: <literal string>", "IV is the same for every message", "symmetric encryption",
                                 "A fixed IV makes CBC deterministic: equal plaintexts give equal ciphertexts. Generate a "
                                 "random IV per message and store it with the ciphertext."))
        elif key == "encryptionScheme" and val.type == "string" and literal_text(val, src).lower() == "pkcs1":
            out.append(_crypto_f(n, "NodeRSA encryptionScheme: 'pkcs1'",
                                 "PKCS#1 v1.5 encryption padding allows padding-oracle (Bleichenbacher) attacks",
                                 "asymmetric encryption", "Use encryptionScheme: 'pkcs1_oaep'."))


def _crypto_f(node, source, guard, sink, reason, sev="medium"):
    return _f("WEAK_CRYPTO", node, sev, source=source, guard=guard, sink=sink, reason=reason)


CRYPTO_HINT_RE = re.compile(r"createCipher|createDecipher|generateKeyPair|NodeRSA|publicEncrypt|privateDecrypt|mode\.ECB|"
                            r"iv\s*:|RSAES|encryptionScheme")


def analyze(root, src: bytes, path) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out: list[dict] = []
    rule_csrf(root, src, code, path, out)
    rule_headers_missing(root, src, code, path, out)
    cookie = bool(re.search(r"(?i)cookie|session", code))
    headers = bool(re.search(r"(?i)helmet|x-frame-options|strict-transport-security|removeHeader", code))
    crypto = bool(CRYPTO_HINT_RE.search(code))
    if not (cookie or headers or crypto):
        return out
    for n in iter_nodes(root):
        t = n.type
        if cookie and t == "pair":
            rule_cookie_attrs(n, src, out)
        if headers and t in {"pair", "call_expression"}:
            rule_headers_disabled(n, src, out)
        if crypto and t in {"call_expression", "new_expression", "pair"}:
            rule_crypto(n, src, root, out)
    return out
