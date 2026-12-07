"""csharp-security: extra sinks and sources found by the CodeQL recall work (same rules, wider sink / source lists).

OPEN_REDIRECT: Server.Transfer, RedirectToPage (low: not an off-site redirect, but the target is attacker chosen).
XSS_RAW_HTML: Razor WriteLiteral(To), `new StringContent(x)` (low), WebForms controls that do not encode
(Label / Literal / HyperLink .Text, Table / Calendar .Caption), a tainted `return` of `IHtmlString.ToHtmlString`.
HARDCODED_SECRET (low): key bytes that reach `.Key =` / `CreateEncryptor` through locals and same-file helpers.
INSECURE_RANDOM (low): Membership.GeneratePassword (biased character choice).
"""
import re

from .common import (
    TaintAnalyzer, STRING_NODES, call_arguments, declared_type_names, enclosing, enclosing_member_name,
    extract_attribute_names, invocation_name, iter_nodes, line_of, make_finding, node_text, short,
)
from .security_web import HTML_TYPE_RE, REDIRECT_GUARDS, RULE_SEVERITY, _leading

TRANSFER_RECV = {"Server"}
REDIRECT_PAGE_METHODS = {"RedirectToPage", "RedirectToPagePermanent", "RedirectToPagePreserveMethod",
                         "RedirectToPagePermanentPreserveMethod"}
RAZOR_WRITERS = {"WriteLiteral", "WriteLiteralTo"}
# WebForms controls whose text is written to the page without HTML encoding.
RAW_TEXT_CONTROLS = {"Label": ("Text",), "HyperLink": ("Text",), "LinkButton": ("Text",), "Table": ("Caption",),
                     "Calendar": ("Caption",), "HtmlGenericControl": ("InnerHtml",), "Panel": ("GroupingText",)}
LITERAL_CONTROLS = {"Literal": ("Text",)}  # Mode defaults to PassThrough, but pages may set Encode: medium
OUTBOUND_HTTP_CALLS = {"PostAsync", "PutAsync", "PatchAsync", "SendAsync", "DeleteAsync", "UploadString"}
KEY_BYTE_SOURCES = {"GetBytes", "FromBase64String", "FromHexString", "HexToBytes", "StringToByteArray"}
KEY_CIPHER_CALLS = {"CreateEncryptor", "CreateDecryptor"}
SYMMETRIC_RE = re.compile(r"Aes|Rijndael|TripleDES|DES\b|RC2|SymmetricAlgorithm|CreateEncryptor|CreateDecryptor|HMAC|SymmetricSecurityKey")
MAC_KEY_TYPES = {"HMACSHA1", "HMACSHA256", "HMACSHA384", "HMACSHA512", "HMACMD5", "SymmetricSecurityKey"}
MAC_STATIC_HASH = {"HMACSHA1", "HMACSHA256", "HMACSHA384", "HMACSHA512", "HMACMD5"}
TEST_MARKS = {"TestClass", "TestFixture", "TestMethod", "Test", "Fact", "Theory", "TestCase", "SetUp", "OneTimeSetUp"}

HARDCODED_KEY_REASON = ("Anyone with read access to the repository or a decompiled binary obtains this key and can "
                        "decrypt or forge every message protected with it; it cannot be rotated without a code "
                        "change. Load the key from Key Vault / user-secrets / environment configuration.")


def hints_for(code: str) -> dict:
    return {
        "redirect": "Transfer(" in code or "RedirectToPage" in code,
        "xss": any(k in code for k in ("WriteLiteral", "StringContent", "ToHtmlString", "Label", "Literal",
                                       "HyperLink", "LinkButton", "Caption", "InnerHtml", "GroupingText")),
        "key": bool(SYMMETRIC_RE.search(code)),
        "random": "GeneratePassword" in code,
    }


def _taint(node, ctx, expr):
    taint: TaintAnalyzer = ctx["taint"]
    scope = taint.scope_of(node)
    if scope is None or expr is None:
        return None
    return taint.expr_taint(expr, taint.tainted(scope))


# --------------------------------------------------------------------------------- OPEN_REDIRECT
def redirect_extra(node, src: bytes, ctx: dict, out: list):
    if node.type != "invocation_expression":
        return
    recv, name = invocation_name(node, src)
    args = call_arguments(node)
    if not args:
        return
    if name == "Transfer" and recv.split(".")[-1] in TRANSFER_RECV:
        label = "Server.Transfer"
    elif name in REDIRECT_PAGE_METHODS and recv in {"", "this", "base"}:
        label = name
    else:
        return
    origin = _leading(node, args[0], ctx, REDIRECT_GUARDS, flow=True)
    if origin:
        out.append(make_finding(
            "OPEN_REDIRECT", line_of(node), severity="low", confidence=0.6,
            source=origin, guard="target page / path not checked against an allowlist",
            sink=f"server-side transfer or page redirect ({label})",
            reason=("The caller chooses which page or path the server transfers to or redirects to. Not an off-site "
                    "redirect, but it can reach pages that were not meant to be linked from this flow. Map the value "
                    "to a fixed set of pages.")))


# --------------------------------------------------------------------------------- XSS_RAW_HTML
def _xss(node, expr, label, out, origin, severity=None, confidence=1.0, guard=None, reason=None):
    out.append(make_finding(
        "XSS_RAW_HTML", line_of(node), severity=severity or RULE_SEVERITY["XSS_RAW_HTML"], confidence=confidence,
        source=origin, guard=guard or "raw HTML output without HtmlEncoder / sanitizer",
        sink=f"HTML response ({label})",
        reason=reason or ("Request text is written as markup, so <script> or event-handler attributes run in other "
                          "users' browsers (session theft, actions as the victim). Encode with HtmlEncoder or "
                          "sanitize.")))


def _control_type(node, recv: str, src: bytes) -> str | None:
    base = recv.removeprefix("this.")
    if not re.fullmatch(r"\w+", base):
        return None
    for t in declared_type_names(node, base, src):
        last = t.split(".")[-1]
        if last in RAW_TEXT_CONTROLS or last in LITERAL_CONTROLS:
            return last
        m = re.match(r"new\s+(?:[\w.]+\.)?(\w+)", t)
        if m and (m.group(1) in RAW_TEXT_CONTROLS or m.group(1) in LITERAL_CONTROLS):
            return m.group(1)
    return None


def _in_tag_helper_attribute(node, src: bytes) -> bool:
    """Generated Razor code buffers a tag helper attribute between BeginWriteTagHelperAttribute() and
    EndWriteTagHelperAttribute(); the buffered text is attribute-encoded when it is rendered."""
    stmt = enclosing(node, {"expression_statement"})
    prev = stmt.prev_named_sibling if stmt is not None else None
    while prev is not None:
        txt = node_text(prev, src)
        if "EndWriteTagHelperAttribute" in txt:
            return False
        if "BeginWriteTagHelperAttribute" in txt:
            return True
        prev = prev.prev_named_sibling
    return False


def xss_extra(node, src: bytes, ctx: dict, out: list):
    t = node.type
    if t == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in RAZOR_WRITERS and recv in {"", "this", "base"} and args and not _in_tag_helper_attribute(node, src):
            expr = args[-1]
            origin = _taint(node, ctx, expr)
            if origin:
                _xss(node, expr, name, out, origin)
    elif t == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is None or node_text(ctype, src).split(".")[-1] != "StringContent":
            return
        args = call_arguments(node)
        if not args or (len(args) > 1 and not any(HTML_TYPE_RE.search(node_text(a, src)) for a in args[1:])
                        and any(re.search(r"(?i)application/|json|xml|plain|MediaTypeNames", node_text(a, src))
                                for a in args[1:])):
            return
        call = enclosing(node, {"invocation_expression"})
        if call is not None and invocation_name(call, src)[1] in OUTBOUND_HTTP_CALLS:
            return  # request body of an outbound HTTP call, not a response
        origin = _taint(node, ctx, args[0])
        if origin:
            explicit_html = any(HTML_TYPE_RE.search(node_text(a, src)) for a in args[1:])  # "text/html" is stated: rendered as markup
            _xss(node, args[0], "new StringContent", out, origin, severity="medium" if explicit_html else "low",
                 confidence=1.0 if explicit_html else 0.5,
                 guard="string content with no encoding (served as text/html when returned from a handler)",
                 reason=("StringContent returned to a browser with a text/html media type is rendered as markup. "
                         "HTML-encode request text first, or send application/json / text/plain."))
    elif t == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None or left.type != "member_access_expression":
            return
        prop = node_text(left.child_by_field_name("name"), src)
        recv = node_text(left.child_by_field_name("expression"), src)
        ctl = _control_type(node, recv, src)
        if ctl is None or prop not in (RAW_TEXT_CONTROLS.get(ctl) or LITERAL_CONTROLS.get(ctl) or ()):
            return
        origin = _taint(node, ctx, right)
        if origin:
            _xss(node, right, f"{ctl}.{prop}", out, origin,
                 severity="medium" if ctl in LITERAL_CONTROLS else None,
                 guard=f"{ctl}.{prop} is written to the page without HTML encoding")
    elif t == "return_statement":
        m = enclosing(node, {"method_declaration"})
        if m is None or enclosing(node, {"lambda_expression", "local_function_statement"}) is not None:
            return
        name = m.child_by_field_name("name")
        if name is None or node_text(name, src) != "ToHtmlString":
            return
        vals = [c for c in node.children if c.is_named]
        origin = _taint(node, ctx, vals[-1]) if vals else None
        if origin:
            _xss(node, vals[-1], "IHtmlString.ToHtmlString", out, origin,
                 guard="the returned text is emitted as raw HTML by the view engine")


# --------------------------------------------------------------------------------- HARDCODED_SECRET (key flow)
def _numeric_key(n, src: bytes) -> bool:
    if n is None or n.type not in {"array_creation_expression", "implicit_array_creation_expression"}:
        return False
    init = next((c for c in n.children if c.type == "initializer_expression"), None)
    if init is None:
        return False
    elems = [c for c in init.children if c.is_named]
    return len(elems) >= 8 and all(c.type == "integer_literal" for c in elems)


class KeyTaint(TaintAnalyzer):
    """Taint engine whose only source is key material written in the code (numeric byte arrays, GetBytes /
    FromBase64String of a long literal). Flows through locals and same-file helper parameters; derivation
    (`new Rfc2898DeriveBytes(pw, salt)`, hashing, any call) ends the flow."""

    PASS = {"identifier", "parenthesized_expression", "conditional_expression", "cast_expression",
            "member_access_expression", "element_access_expression", "postfix_unary_expression"}

    def _const_literal(self, expr) -> bool:
        """A name that is a `const` / `static readonly` string field (or local const) holding a literal of 8+ chars,
        declared once in this file."""
        nm = expr.child_by_field_name("name") if expr.type == "member_access_expression" else expr
        if nm is None or nm.type != "identifier":
            return False
        name = node_text(nm, self.src)
        cache = self.__dict__.setdefault("_const_lits", {})
        if name not in cache:
            vals = []
            for n in iter_nodes(self.root):
                if n.type in {"field_declaration", "local_declaration_statement"}:
                    mods = " ".join(node_text(c, self.src) for c in n.children if c.type == "modifier")
                    if "const" not in mods.split() and not ("static" in mods.split() and "readonly" in mods.split()) \
                            and n.type == "field_declaration":
                        continue
                    if n.type == "local_declaration_statement" and "const" not in node_text(n, self.src).split()[:2]:
                        continue
                    for d in iter_nodes(n):
                        if d.type == "variable_declarator" and any(c.type == "identifier" and node_text(c, self.src) == name for c in d.children):
                            kids = [c for c in d.children if c.is_named and c.type != "identifier"]
                            lit = kids[-1] if kids else None
                            if lit is not None and lit.type == "equals_value_clause":
                                lit = next((c for c in lit.children if c.is_named), None)
                            vals.append(lit is not None and lit.type in STRING_NODES and lit.type != "interpolated_string_expression"
                                        and len(node_text(lit, self.src).strip('@"')) >= 8)
            cache[name] = len(vals) == 1 and vals[0]
        return cache[name]

    def expr_taint(self, expr, taint):
        t = expr.type
        if _numeric_key(expr, self.src):
            return "hard-coded key bytes"
        if t in {"identifier", "member_access_expression"} and self._const_literal(expr):
            return "hard-coded key text"
        if t == "invocation_expression":
            recv, name = invocation_name(expr, self.src)
            args = call_arguments(expr)
            if name in KEY_BYTE_SOURCES and args and args[-1].type in STRING_NODES and \
                    len(node_text(args[-1], self.src).strip('@$"')) >= 8:
                return "hard-coded key text"
            if name in KEY_BYTE_SOURCES and args and args[-1].type not in STRING_NODES:
                inner = self.expr_taint(args[-1], taint)
                return inner if inner and inner.startswith("hard-coded") else None
            if name in {"ToArray", "Clone"} and recv:
                fn = expr.child_by_field_name("function")
                inner = fn.child_by_field_name("expression") if fn is not None else None
                return self.expr_taint(inner, taint) if inner is not None else None
            return None
        if t not in self.PASS:
            return None
        hit = super().expr_taint(expr, taint)
        return hit if hit and hit.startswith("hard-coded") else None


def _sink_label(node, src: bytes) -> str:
    """Name of the key sink only. The key expression is never quoted: it may contain the secret itself."""
    if node.type == "object_creation_expression":
        t = node.child_by_field_name("type")
        return f"the key argument of new {node_text(t, src).split('.')[-1]}" if t is not None else "a key argument"
    if node.type == "invocation_expression":
        return f"the key argument of {invocation_name(node, src)[1]}()"
    return "the .Key property"


def _test_scope(node, src: bytes) -> bool:
    m = enclosing(node, {"method_declaration", "constructor_declaration"})
    c = enclosing(node, {"class_declaration"})
    return bool((m is not None and extract_attribute_names(m, src) & TEST_MARKS) or
                (c is not None and extract_attribute_names(c, src) & TEST_MARKS))


def hardcoded_key(node, src: bytes, ctx: dict, out: list):
    kt: KeyTaint = ctx.get("_key_taint")
    if kt is None:
        kt = ctx["_key_taint"] = KeyTaint(ctx["taint"].root, src)
    exprs = []
    mac = False
    if node.type == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None and right is not None and node_text(left, src).split(".")[-1] == "Key" \
                and not _numeric_key(right, src):
            exprs.append(right)
    elif node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in KEY_CIPHER_CALLS and args:
            exprs.append(args[0])
        elif name == "HashData" and recv.split(".")[-1] in MAC_STATIC_HASH and len(args) >= 2:
            exprs.append(args[0])
            mac = True
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        args = call_arguments(node)
        if ctype is not None and node_text(ctype, src).split(".")[-1] in MAC_KEY_TYPES and args:
            exprs.append(args[0])
            mac = True
    for e in exprs:
        scope = kt.scope_of(node)
        origin = kt.expr_taint(e, kt.tainted(scope)) if scope is not None else None
        if origin and mac and _test_scope(node, src):
            origin = None
        if origin:
            out.append(make_finding(
                "HARDCODED_SECRET", line_of(node), severity="high" if mac else "low", confidence=0.8 if mac else 0.6,
                source=f"{origin} reaches {_sink_label(node, src)} (value redacted)",
                guard="symmetric key embedded in source instead of configuration / secret store",
                sink="symmetric cipher key", reason=HARDCODED_KEY_REASON))
            return


# --------------------------------------------------------------------------------- INSECURE_RANDOM
def random_extra(node, src: bytes, ctx: dict, out: list):
    if node.type != "invocation_expression":
        return
    recv, name = invocation_name(node, src)
    if name == "GeneratePassword" and recv.split(".")[-1] == "Membership":
        out.append(make_finding(
            "INSECURE_RANDOM", line_of(node), severity="low", confidence=0.6,
            source="Membership.GeneratePassword",
            guard="password drawn from a biased character set by a framework helper",
            sink="generated password",
            reason=("Membership.GeneratePassword maps random bytes onto a small alphabet with a measurable bias and "
                    "limited length control. Build passwords from RandomNumberGenerator.GetInt32 over your own "
                    "alphabet.")))


def run(node, src: bytes, ctx: dict, out: list, hints: dict):
    t = node.type
    if hints["redirect"] and t == "invocation_expression":
        ctx["taint"].sink_kind = "redirect"
        redirect_extra(node, src, ctx, out)
        ctx["taint"].sink_kind = None
    if hints["xss"] and t in {"invocation_expression", "object_creation_expression", "assignment_expression",
                              "return_statement"}:
        ctx["taint"].sink_kind = "xss"
        xss_extra(node, src, ctx, out)
        ctx["taint"].sink_kind = None
    if hints["key"] and t in {"assignment_expression", "invocation_expression", "object_creation_expression"}:
        hardcoded_key(node, src, ctx, out)
    if hints["random"] and t == "invocation_expression":
        random_extra(node, src, ctx, out)
