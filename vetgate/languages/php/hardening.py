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


# ------------------------------------------------------------------ WEAK_CRYPTO variants
IV_FREE_RE = re.compile(r"(?i)(?:^|-)(?:ecb)$|^(?:aes|bf|cast5|des|rc2|rc4)[-\w]*ecb$")
NEEDS_IV_RE = re.compile(r"(?i)-(?:cbc|cfb\d*|ofb|ctr|gcm|ccm|xts)\b|-(?:cbc|cfb|ofb|ctr)$|^(?:chacha20)")
MIN_ASYM_BITS = 2048
MIN_TAG_BYTES = 12
PKCS1_NAMES = {"OPENSSL_PKCS1_PADDING"}


def _crypto_f(node, source, guard, sink, reason, sev="medium"):
    return _f("WEAK_CRYPTO", node, sev, source=source, guard=guard, sink=sink, reason=reason)


def _const_literal(n, src) -> bool:
    return n is not None and (string_value(n, src) is not None or
                              (n.type in {"string", "encapsed_string", "heredoc", "nowdoc"} and
                               not any(c.type in {"variable_name", "member_access_expression"} for c in n.named_children)))


def _static_iv(arg, root_scope, src, class_node) -> bool:
    if arg is None:
        return False
    if arg.type in {"string", "encapsed_string"}:
        return string_value(arg, src) is not None
    if arg.type == "function_call_expression":
        _, fname = call_name(arg, src)
        if fname in {"str_repeat", "hex2bin", "base64_decode", "pack", "chr", "md5", "sha1", "hash", "substr"}:
            inner = call_args(arg)
            return bool(inner) and all(_const_literal(a, src) or a.type == "integer" for a in inner) \
                if fname != "substr" else bool(inner) and _static_iv(inner[0], root_scope, src, class_node)
    if arg.type == "class_constant_access_expression" and class_node is not None:
        cname = node_text(arg.named_children[-1], src)
        for c in iter_nodes(class_node):
            if c.type == "const_element" and node_text(c.named_children[0], src) == cname and len(c.named_children) > 1:
                return _static_iv(c.named_children[-1], root_scope, src, class_node)
    if arg.type == "variable_name":
        name = node_text(arg, src)
        assigns, other = [], 0
        for n in iter_nodes(root_scope):
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and node_text(left, src) == name:
                    assigns.append(n.child_by_field_name("right"))
            elif n.type == "formal_parameters":
                if any(node_text(c, src).split("=")[0].strip().endswith(name) for c in n.named_children):
                    other += 1
            elif n.type in {"reference_assignment_expression", "augmented_assignment_expression"}:
                left = n.child_by_field_name("left")
                if left is not None and node_text(left, src) == name:
                    other += 1
        if len(assigns) == 1 and not other:
            # passed by reference to a filler (openssl_random_pseudo_bytes($len, $strong) never fills args): fine
            return _static_iv(assigns[0], root_scope, src, class_node)
    return False


def _scope_of(n):
    cur = n.parent
    while cur is not None and cur.type not in {"function_definition", "method_declaration", "program",
                                               "anonymous_function", "arrow_function"}:
        cur = cur.parent
    return cur


def _class_of(n):
    cur = n.parent
    while cur is not None and cur.type not in {"class_declaration", "trait_declaration"}:
        cur = cur.parent
    return cur


def rule_crypto(n, src, out):
    if n.type == "class_constant_access_expression":
        txt = node_text(n, src)
        if re.search(r"(?:RSA)::ENCRYPTION_PKCS1\b", txt):
            out.append(_crypto_f(n, txt, "PKCS#1 v1.5 encryption padding allows padding-oracle (Bleichenbacher) attacks",
                                 "asymmetric encryption", "Use RSA::ENCRYPTION_OAEP (the phpseclib default)."))
        return
    if n.type == "name" and node_text(n, src) == "MCRYPT_MODE_ECB":
        out.append(_crypto_f(n, "MCRYPT_MODE_ECB", "ECB mode leaks plaintext patterns and is not authenticated",
                             "symmetric encryption",
                             "Equal plaintext blocks give equal ciphertext blocks (and mcrypt is removed from PHP 7.2+). "
                             "Use openssl_encrypt with aes-256-gcm and a random IV."))
        return
    if n.type != "function_call_expression":
        return
    _, name = call_name(n, src)
    args = call_args(n)
    lname = name.lower()
    if lname in {"openssl_encrypt", "openssl_decrypt"} and len(args) >= 2:
        alg = (string_value(args[1], src) or "").lower()
        if not alg:
            return
        if re.search(r"(?:^|-)ecb$", alg):
            out.append(_crypto_f(n, f"{name}(..., '{alg}', ...)", "ECB mode leaks plaintext patterns and is not authenticated",
                                 "symmetric encryption",
                                 "Equal plaintext blocks give equal ciphertext blocks. Use aes-256-gcm with a random IV "
                                 "(openssl_random_pseudo_bytes) and a 16-byte tag."))
            return
        if NEEDS_IV_RE.search(alg):
            if len(args) < 5:
                out.append(_crypto_f(n, f"{name}(..., '{alg}', ...) without an IV", "empty IV (PHP warns and uses zeros)",
                                     "symmetric encryption",
                                     "With no IV the cipher uses an all-zero IV: equal plaintexts give equal ciphertexts. "
                                     "Pass a random IV (openssl_cipher_iv_length + random_bytes) and store it with the "
                                     "ciphertext."))
            elif _static_iv(args[4], _scope_of(n) or n, src, _class_of(n)):
                out.append(_crypto_f(n, f"{name}(..., '{alg}', ..., <constant IV>)", "IV is the same for every message",
                                     "symmetric encryption",
                                     "A fixed IV makes the cipher deterministic: equal plaintexts leak and a repeated GCM "
                                     "nonce reveals the authentication key. Generate a random IV per message and store it "
                                     "with the ciphertext."))
            if "gcm" in alg and lname == "openssl_encrypt" and len(args) >= 8 and args[7].type == "integer":
                try:
                    tl = int(node_text(args[7], src))
                except ValueError:
                    tl = None
                if tl is not None and tl < MIN_TAG_BYTES:
                    out.append(_crypto_f(n, f"openssl_encrypt(..., '{alg}', ..., tag_length {tl})",
                                         f"authentication tag truncated to {tl} bytes", "AES-GCM",
                                         "A short GCM tag makes forgery feasible. Use the default 16-byte tag "
                                         "(minimum 12)."))
    elif lname == "openssl_pkey_new" and args and args[0].type == "array_creation_expression":
        bits = _pairs_local(args[0], src).get("private_key_bits")
        if bits is not None and bits.type == "integer" and int(node_text(bits, src)) < MIN_ASYM_BITS:
            out.append(_crypto_f(n, f"openssl_pkey_new(['private_key_bits' => {node_text(bits, src)}])",
                                 f"key shorter than {MIN_ASYM_BITS} bits", "asymmetric cryptography",
                                 "1024-bit and shorter RSA keys can be factored with modest resources; use at least 2048 "
                                 "bits."))
    elif lname in {"openssl_public_encrypt", "openssl_private_decrypt"} and len(args) >= 3:
        if len(args) == 3:
            out.append(_crypto_f(n, f"{name}(...) with the default PKCS#1 v1.5 padding",
                                 "default padding is OPENSSL_PKCS1_PADDING (padding-oracle attacks)",
                                 "asymmetric encryption",
                                 "Pass OPENSSL_PKCS1_OAEP_PADDING as the fourth argument.", sev="low"))
        elif node_text(args[3], src).strip() in PKCS1_NAMES:
            out.append(_crypto_f(n, f"{name}(..., OPENSSL_PKCS1_PADDING)",
                                 "PKCS#1 v1.5 encryption padding allows padding-oracle (Bleichenbacher) attacks",
                                 "asymmetric encryption", "Use OPENSSL_PKCS1_OAEP_PADDING."))


def _pairs_local(arr, src):
    out = {}
    for el in arr.named_children:
        if el.type == "array_element_initializer" and len(el.named_children) == 2:
            k = string_value(el.named_children[0], src)
            if k is not None:
                out[k] = el.named_children[1]
    return out


CRYPTO_HINT_RE = re.compile(r"openssl_|MCRYPT_MODE_ECB|ENCRYPTION_PKCS1")


def analyze(root, src: bytes, path) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out: list[dict] = []
    _csrf_laravel(root, src, code, out)
    if re.search(r"(?i)same_?site|ini_set|setcookie|session", code) or (path is not None and path.name.lower() == "session.php"):
        _cookie_attrs(root, src, path, out)
    if CRYPTO_HINT_RE.search(code):
        for n in iter_nodes(root):
            rule_crypto(n, src, out)
    return out
