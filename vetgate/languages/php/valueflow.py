"""Value / option flow for PHP: which literals, flags and secrets reach a sensitive call.

The taint engine of taint.py is reused with a different value algebra. A fact is a set of tokens instead of a
request description: `S:<text>` for a string literal, `I:<n>` for an integer, `C:<NAME>` for a constant or flag.
`|` unions flags, `& ~X` removes one, a later key of `array_merge` / `array_replace` / `+` overrides an earlier one,
branches union, and a property default joins what the methods write. Reads of the environment, configuration and
function results are clean (no token), so a secret that is fetched at run time never matches.

Sinks (below): XXE parser flags, hash / cipher algorithm names, TLS verification options, hard-coded credentials
reaching connections and signing calls.
"""
import re

from ...core import make_finding, short
from ..nodejs.security import _looks_secret
from . import common as _common
from .common import (CALL_TYPES, SANITIZERS, lazy_flow, call_args, call_name, enclosing, iter_nodes, line_of, node_text, string_value)
from .taint import TaintAnalyzer

SEP = TaintAnalyzer.SEP

MODULE = "php-security"
TOKEN_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]*$")
PASS_CTX_RE = re.compile(r"(?i)passw|\bpwd\b|\$pass\b|secret|token|credential|digest|salt")
NUM_TYPES = {"integer", "float"}


class ConstFlow(TaintAnalyzer):
    KIND_SAN = {}
    SAN = SANITIZERS
    OVERRIDE = True
    CAST_KILLS = False

    def __init__(self, root, src):
        self._defaults_cache: dict = {}
        super().__init__(root, src)

    # ---- no request sources, no validators: only values
    def is_source(self, n):
        return None

    def _validated(self, sc) -> set:
        return set()

    def _scalar_checked(self, sc) -> set:
        return set()

    def _is_guard_like(self, F) -> bool:
        return False

    def _route_params(self, sc) -> dict:
        return {}

    def _sanitizes(self, low, name) -> bool:
        return False

    def _tag(self, desc, suffix):
        return desc

    def _tagged(self, comp):
        return comp

    # ---- token algebra
    @staticmethod
    def _tokens(comp) -> set:
        out = set()
        for f in comp.values():
            if f and f[0]:
                out.update(f[0].split(SEP))
        return out

    @staticmethod
    def _mk(tokens) -> dict:
        return {"": (SEP.join(sorted(tokens)), False)} if tokens else {}

    def _join(self, a, b):
        if a is None:
            return b
        if b is None:
            return a
        if a[0] == b[0]:
            return a
        return (SEP.join(sorted(set(a[0].split(SEP)) | set(b[0].split(SEP)))), False)

    def _collapse(self, c: dict):
        toks = self._tokens(c)
        return (SEP.join(sorted(toks)), False) if toks else None

    def _literal(self, n):
        t = n.type
        if t in {"string", "encapsed_string", "nowdoc", "heredoc"}:
            v = string_value(n, self.src)
            return None if v is None else "S:" + v
        if t == "integer":
            return "I:" + node_text(n, self.src)
        if t in {"boolean", "null"}:
            return "C:" + node_text(n, self.src).lower()
        if t in {"name", "qualified_name"}:
            txt = node_text(n, self.src).lstrip("\\")
            if txt.lower() in {"true", "false", "null"}:
                return "C:" + txt.lower()
            if TOKEN_NAME_RE.match(txt):
                return "C:" + txt
        return None

    def _class_const(self, n):
        """Value node of `self::X` / `Cls::X` when the class constant is declared in this file."""
        kids = [c for c in n.named_children]
        if len(kids) < 2:
            return None
        scope, name = node_text(kids[0], self.src).lstrip("\\"), node_text(kids[-1], self.src)
        cls = enclosing(n, {"class_declaration", "trait_declaration", "enum_declaration"}) \
            if scope.lower() in {"self", "static"} else self._class_by_name(scope.rsplit("\\", 1)[-1])
        for c in (self._chain(cls) if cls is not None else []):
            for x in iter_nodes(c):
                if x.type == "const_element" and x.named_children and node_text(x.named_children[0], self.src) == name:
                    return x.named_children[-1]
        return None

    def comp(self, n, env) -> dict:
        if n is None:
            return {}
        t = n.type
        lit = self._literal(n)
        if lit is not None and not (t == "encapsed_string" and any(
                c.type in {"variable_name", "member_access_expression", "subscript_expression"} for c in n.named_children)):
            return {"": (lit, False)}
        if t == "class_constant_access_expression":
            v = self._class_const(n)
            if v is not None:
                return self.comp(v, {})
            last = n.named_children[-1] if n.named_children else None
            if last is not None and TOKEN_NAME_RE.match(node_text(last, self.src)):
                return {"": ("C:" + node_text(last, self.src), False)}
            return {}
        if t == "binary_expression":
            op = n.child_by_field_name("operator")
            ot = op.type if op is not None else ""
            l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
            if ot in {"|", "^"}:
                return self._mk(self._tokens(self.comp(l, env)) | self._tokens(self.comp(r, env)))
            if ot == "&":
                lt = self._tokens(self.comp(l, env))
                if r is not None and r.type == "unary_op_expression" and node_text(r, self.src).lstrip().startswith("~"):
                    lt -= self._tokens(self.comp(r.named_children[-1], env))
                return self._mk(lt)
        if t == "unary_op_expression" and node_text(n, self.src).lstrip().startswith("~"):
            return {}
        if t == "function_call_expression":
            _, nm = call_name(n, self.src)
            if nm.lower() in {"strtolower", "strtoupper", "trim", "mb_strtolower", "mb_strtoupper", "strval", "constant"}:
                a = call_args(n)
                return self.comp(a[0], env) if a else {}
        return super().comp(n, env)

    def _augassign(self, n, env, validated, main):
        left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
        op = n.child_by_field_name("operator")
        path = self.path_of(left) if left is not None else None
        if path is None or right is None or op is None:
            return
        if op.type == "|=":
            self._store(env, path, self._mk(self._tokens(env_comp(self, path, env)) | self._tokens(self.comp(right, env.d))),
                        validated, main=main)
        elif op.type == "&=":
            cur = self._tokens(env_comp(self, path, env))
            if right.type == "unary_op_expression" and node_text(right, self.src).lstrip().startswith("~"):
                cur -= self._tokens(self.comp(right.named_children[-1], env.d))
            self._store(env, path, self._mk(cur), validated, main=main)
        elif op.type == ".=":
            env.kill(path)
        else:
            super()._augassign(n, env, validated, main)

    def _defaults(self, cls) -> dict:
        got = self._defaults_cache.get(cls.id)
        if got is None:
            got = {}
            for c in self._chain(cls):
                for d in iter_nodes(c):
                    if d.type == "property_element" and len(d.named_children) >= 2 and \
                            enclosing(d, {"class_declaration", "trait_declaration"}) is not None:
                        key = "$this." + node_text(d.named_children[0], self.src).lstrip("$")
                        for rel, f in self.comp(d.named_children[-1], {}).items():
                            got[key + rel] = f
            self._defaults_cache[cls.id] = got
        return got

    def _class_seed(self, cls) -> dict:
        out = super()._class_seed(cls)
        for k, f in self._defaults(cls).items():
            root = ".".join(k.split(".")[:2])
            if not any(o == root or o.startswith(root + ".") for o in out):
                out[k] = f
        return out

    def _record_exit(self, d: dict):
        cls = self._cur_cls
        if cls is None:
            return
        defaults = self._defaults(cls)
        super()._record_exit({k: f for k, f in d.items() if defaults.get(k) != f})


def env_comp(vf: ConstFlow, path: str, env) -> dict:
    from .taint import _lookup
    return _lookup(env.d, path)


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


# ---------------------------------------------------------------------------------------------------- sinks
XXE_OPTIONS = {"simplexml_load_string": 2, "simplexml_load_file": 2, "loadxml": 1, "load": 1, "xml": 2, "open": 2}
WEAK_HASHES = {"md5", "md4", "md2", "sha1", "crc32", "crc32b", "crc32c", "adler32", "fnv132", "joaat"}
WEAK_CIPHER_RE = re.compile(r"(?i)(?:^|-)(?:des|rc4|rc2|bf|ecb)(?:-|$)|des-ede")
TLS_KEYS = {"verify", "verify_peer", "verify_peer_name", "verify_host", "CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST"}
CRED_SINKS = {  # call name -> (argument index of the secret, what it is)
    "pdo": (2, "database password"), "mysqli": (2, "database password"), "mysqli_connect": (2, "database password"),
    "mysqli_real_connect": (3, "database password"), "ldap_bind": (2, "directory bind password"),
    "ftp_login": (2, "FTP password"), "ssh2_auth_password": (2, "SSH password"), "hash_hmac": (2, "HMAC key"),
    "openssl_encrypt": (2, "encryption key"), "openssl_decrypt": (2, "encryption key"),
    "sodium_crypto_secretbox": (2, "encryption key"), "sodium_crypto_secretbox_open": (2, "encryption key"),
    "amqpstreamconnection": (3, "broker password"),
}
CRED_STATIC = {("JWT", "encode"): (1, "JWT signing key")}
CRED_SKIP_RE = re.compile(r"(?i)^(?:|null|none|false|true|0|1|\$\{.*\}|%env\(.*\)%|<.*>|\{\{.*\}\}|x+|\*+|your[-_ ].*|"
                          r"changeme|example|dummy|todo|n/?a)$")


def _secret_literal(tokens) -> str | None:
    for t in sorted(tokens):
        if t.startswith("S:"):
            v = t[2:]
            if len(v) >= 3 and not CRED_SKIP_RE.match(v) and not v.startswith(("env(", "getenv", "config(", "$")):
                return v
    return None


def _literals(root, src) -> set:
    """Lower-cased text of every string literal and name in the file. Every token the value flow reports on
    (option keys, flag constants, algorithm names) comes from one of them, so a rule whose words are absent
    cannot produce a finding and its analyzer is not needed."""
    out = set()
    for n in iter_nodes(root):
        if n.type in {"string", "encapsed_string"}:
            v = string_value(n, src)
            if v is not None:
                out.add(v.lower())
        elif n.type == "name":
            out.add(node_text(n, src).lower())
    return out


TLS_KEYS_L = {k.lower() for k in TLS_KEYS}


def analyze_values(root, src: bytes, text: str) -> list[dict]:
    vf = lazy_flow(lambda: ConstFlow(root, src))
    lits = _literals(root, src)
    g_xxe = any(x.startswith("libxml_") for x in lits)
    g_tls = bool(lits & TLS_KEYS_L)
    g_crypto = any(x in WEAK_HASHES or WEAK_CIPHER_RE.search(x) for x in lits)
    g_cookie = bool(lits & {"secure", "httponly"})
    if _common.FLOW_EAGER:  # test mode: every handler runs, the gates above must not matter
        g_xxe = g_tls = g_crypto = g_cookie = True
    out: list[dict] = []
    seen: set = set()

    def add(f):
        key = (f["rule"], f["line"])
        if key not in seen:
            seen.add(key)
            out.append(f)

    for n in iter_nodes(root):
        t = n.type
        if t in CALL_TYPES or t == "object_creation_expression":
            recv, name = call_name(n, src) if t != "object_creation_expression" else ("", "")
            args = call_args(n)
            if t == "object_creation_expression":
                cn = next((c for c in n.named_children if c.type in {"name", "qualified_name"}), None)
                name = node_text(cn, src).lstrip("\\").rsplit("\\", 1)[-1] if cn is not None else ""
                if name == "SimpleXMLElement" and g_xxe:
                    _xxe(vf, n, args, 1, add)
                if name in {"Client", "HttpClient"} and g_tls:
                    _tls(vf, n, args, add)
            low = name.lower()
            if low in XXE_OPTIONS and t != "object_creation_expression" and g_xxe:
                _xxe(vf, n, args, XXE_OPTIONS[low], add)
            if low in {"hash", "hash_hmac", "hash_pbkdf2", "openssl_encrypt", "openssl_decrypt"} and g_crypto:
                _crypto(vf, n, low, args, add)
            if t != "object_creation_expression" and g_tls and low in {"curl_setopt", "curl_setopt_array", "request",
                                                                       "get", "post", "put", "patch", "delete", "send",
                                                                       "create", "stream_context_create"}:
                _tls(vf, n, args, add, call=low)
            if low in {"setcookie", "setrawcookie", "session_set_cookie_params"} and t == "function_call_expression" \
                    and g_cookie:
                _cookie(vf, n, low, args, add)
            key = low
            if key in CRED_SINKS:
                _cred(vf, n, args, CRED_SINKS[key], name, add)
            if t == "scoped_call_expression" and (recv.rsplit("\\", 1)[-1], name) in CRED_STATIC:
                _cred(vf, n, args, CRED_STATIC[(recv.rsplit("\\", 1)[-1], name)], f"{recv}::{name}", add)
            if t == "object_creation_expression" and low in {"pdo", "mysqli", "amqpstreamconnection"}:
                pass
    return out


def _arg(args, i):
    return args[i] if 0 <= i < len(args) else None


def _xxe(vf, n, args, idx, add):
    a = _arg(args, idx)
    if a is None:
        return
    toks = vf._tokens(vf.comp_of(a))
    if "C:LIBXML_NOENT" in toks:
        add(_f("XXE", n, "medium", source="LIBXML_NOENT in the parser options", guard="external entities enabled",
               sink="XML parser", reason="Entity substitution lets a crafted XML document read local files or reach "
                                         "internal hosts. Drop LIBXML_NOENT (and LIBXML_DTDLOAD) from the options."))
    elif "C:LIBXML_DTDLOAD" in toks and "C:LIBXML_DTDATTR" in toks:
        add(_f("XXE", n, "medium", source="LIBXML_DTDLOAD | LIBXML_DTDATTR", guard="external DTD loaded",
               sink="XML parser", reason="Loading external DTDs lets a crafted document pull in attacker content."))


def _crypto(vf, n, low, args, add):
    idx = 1 if low.startswith("openssl") else 0
    a = _arg(args, idx)
    if a is None or (low.startswith("openssl") and a.type in {"string", "encapsed_string"}):
        return  # a literal cipher name is the job of the literal rules
    toks = {t[2:].lower() for t in vf._tokens(vf.comp_of(a)) if t.startswith("S:")}
    if low.startswith("openssl"):
        bad = next((t for t in toks if WEAK_CIPHER_RE.search(t)), None)
        if bad:
            add(_f("WEAK_CRYPTO", n, "medium", source=f"cipher {bad}", guard="broken or unauthenticated cipher",
                   sink=f"{low}()", reason="DES / RC4 / ECB are broken or leak structure. Use aes-256-gcm."))
        return
    bad = next((t for t in toks if t in WEAK_HASHES), None)
    if not bad:
        return
    data = _arg(args, 2 if low == "hash_pbkdf2" else 1)
    ctx = (node_text(data, vf.src) if data is not None else "") + " " + (
        node_text(enclosing(n, {"method_declaration", "function_definition"}).child_by_field_name("name"), vf.src)
        if enclosing(n, {"method_declaration", "function_definition"}) is not None else "")
    if low == "hash_pbkdf2" or PASS_CTX_RE.search(ctx):
        add(_f("WEAK_CRYPTO", n, "medium", source=f"{low}() with algorithm {bad}", guard="fast hash for a secret",
               sink="credential / token hashing", reason="md5 / sha1 are cracked in seconds. Use password_hash() / "
                                                         "password_verify() or hash_pbkdf2 with sha256+."))


def _tls(vf, n, args, add, call=""):
    """Options arrays that switch certificate verification off, wherever they were assembled."""
    cands = []
    if call == "curl_setopt" and len(args) >= 3:
        k = node_text(args[1], vf.src)
        if k in TLS_KEYS and args[2].type not in {"boolean", "integer", "name"}:
            cands.append((k, vf._tokens(vf.comp_of(args[2]))))
    else:
        for a in args:
            if a.type == "array_creation_expression":
                continue  # literal arrays are the job of the literal rule
            c = vf.comp_of(a)
            for rel, f in c.items():
                last = rel.rsplit(".", 1)[-1]
                if last in TLS_KEYS:
                    cands.append((last, set(f[0].split(SEP))))
    for k, toks in cands:
        if toks & {"C:false", "I:0"} and not toks & {"C:true", "I:1", "I:2"}:
            add(_f("CERT_VALIDATION_DISABLED", n, "high", source=f"{k} = false", guard="TLS certificate validation turned off",
                   sink="HTTPS connection", reason="Without certificate checks any network attacker can read and alter "
                                                   "the traffic (MITM). Fix the CA bundle instead."))
            return


AUTH_COOKIE_RE = re.compile(r"(?i)sess|token|auth|jwt|sid|remember|login|refresh")


def _cookie(vf, n, low, args, add):
    """Cookie options assembled in an array variable: `secure => false`, `httponly => false` on an auth cookie."""
    session = low == "session_set_cookie_params"
    idx = 0 if session else 2
    a = _arg(args, idx)
    if a is None or a.type == "array_creation_expression":
        return  # literal options are the job of the literal rule
    name = "session" if session else (string_value(args[0], vf.src) if args and args[0].type in {"string"} else "")
    comp = vf.comp_of(a)
    flags = {rel.rsplit(".", 1)[-1].lower(): set(f[0].split(SEP)) for rel, f in comp.items()}
    if flags.get("secure", set()) & {"C:false", "I:0"} and not flags["secure"] & {"C:true", "I:1"}:
        add(_f("INSECURE_COOKIE", n, "medium", source=f"{low}(...) secure: false", guard="cookie sent over plain HTTP",
               sink="browser cookie", reason="secure=false leaks the session over HTTP."))
    elif flags.get("httponly", set()) & {"C:false", "I:0"} and not flags["httponly"] & {"C:true", "I:1"} and \
            (session or AUTH_COOKIE_RE.search(name or "")):
        add(_f("INSECURE_COOKIE", n, "medium", source=f"{low}(...) httponly: false",
               guard="auth/session cookie readable from JavaScript", sink="browser cookie",
               reason="httponly=false on a session cookie lets any XSS steal it."))


def _cred(vf, n, args, spec, name, add):
    idx, what = spec
    if n.type == "scoped_call_expression" or n.type != "object_creation_expression":
        pass
    a = _arg(args, idx)
    if a is None:
        return
    lit = _secret_literal(vf._tokens(vf.comp_of(a)))
    if lit is not None and "key" in what and not (_looks_secret(lit) or len(lit) >= 20):
        lit = None  # short readable keys ('wc-api') are namespaces, not secrets
    if lit is not None:
        add(_f("HARDCODED_SECRET", n, "high", source=f"literal reaches the {what}", guard="secret committed in source",
               sink=f"{name}()", reason="A credential or key written in code leaks through the repo and builds. Load "
                                        "it from the environment or a secret store and rotate this one."))
