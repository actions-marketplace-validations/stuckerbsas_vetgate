"""Node.js / TypeScript pack: parsers, helpers and the intra-file taint engine.

Same model as the C# pack: one file, taint per function (closures inherit), request data followed through
locals, destructuring, template strings and well-known builders; same-file helper summaries for returns.
"""
import re
from pathlib import Path

import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from tree_sitter import Language, Parser

from ..csharp.common import enclosing, iter_nodes, line_of, node_text  # generic tree helpers  # noqa: F401
from ...core import make_finding, short  # noqa: F401

_JS = Language(tsjs.language())
_TS = Language(tsts.language_typescript())
_TSX = Language(tsts.language_tsx())
PARSERS = {
    ".js": Parser(_JS), ".mjs": Parser(_JS), ".cjs": Parser(_JS), ".jsx": Parser(_JS),
    ".ts": Parser(_TS), ".mts": Parser(_TS), ".cts": Parser(_TS), ".tsx": Parser(_TSX),
}

FUNCTION_LIKE = {"function_declaration", "function_expression", "arrow_function", "method_definition",
                 "generator_function_declaration", "generator_function", "function"}
STRING_NODES = {"string", "template_string"}
LITERAL_NODES = {"string", "number", "true", "false", "null", "undefined", "regex"}

HTTP_VERBS = {"get", "post", "put", "patch", "delete", "del", "all", "options", "head", "use", "route"}
ROUTER_RECEIVER_RE = re.compile(r"(?i)^(?:app|router|server|api|routes?|fastify|instance|r|express\(\)|"
                                r"express\.Router\(\)|\w*router|\w*app)$")
NEXT_HANDLER_NAMES = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "handler", "middleware"}
NEST_PARAM_DECORATORS = {"Body", "Query", "Param", "Headers", "Req", "Request", "UploadedFile", "Cookies"}
REQ_DEFAULT_NAMES = {"req", "request", "ctx"}
REQ_FIELDS = ("query", "body", "params", "headers", "cookies", "signedCookies", "files", "file", "url",
              "originalUrl", "path", "rawBody", "queryStringParameters", "pathParameters",
              "multiValueQueryStringParameters", "nextUrl")
CLIENT_SOURCE_RE = re.compile(r"^(?:window\.|document\.|globalThis\.)?location\.(?:search|hash|href|pathname)\b|"
                              r"^document\.(?:URL|documentURI|referrer|cookie)\b|^window\.name\b")
# pasted / dropped HTML (text/html only; plain text is usually sanitized or inserted as text): attacker-supplied HTML the page did not author (not URL data: no redirect findings)
BROWSER_INPUT_RE = re.compile(r"^(?:await\s+)?[\w$.?]*(?:clipboardData|dataTransfer)\.getData\(\s*['\"](?:text/html|html)['\"]\s*\)")
# Angular ActivatedRoute: this.route.snapshot.queryParams['x'], route.paramMap.get('id'), activatedRoute.fragment
ANGULAR_ROUTE_RE = re.compile(r"^(?:await)?(?:this\.)?\w*[Rr]oute\.(?:snapshot\.)?(?:queryParams|params|paramMap|queryParamMap|fragment)\b")
# text read back from the page (form fields, element text / attributes): reaching a markup sink = XSS through the DOM.
# Always reported low and only for XSS (nodejs/__init__.py): it is the page's own content, not request data.
DOM_TEXT_RE = re.compile(
    r"^(?:await)?(?:"
    r"\$\((?!this\))[^()]*\)(?:\.(?:find|closest|children|first|last|eq|parent)\([^()]*\))*\.(?:val|text)\(\)$|"
    r"\$\((?!this\))[^()]*\)(?:\.(?:find|closest|children|first|last|eq|parent)\([^()]*\))*\.(?:attr|prop)\(['\"][\w-]+['\"]\)$|"
    r"document\.(?:getElementById|querySelector)\([^()]*\)\.(?:innerText|textContent|value)$|"
    r"document\.(?:querySelectorAll|getElementsByName|getElementsByClassName|getElementsByTagName)\([^()]*\)\[\d+\]\.(?:innerText|textContent|value)$|"
    r"document\.(?:getElementById|querySelector)\([^()]*\)\.getAttribute\(['\"][\w-]+['\"]\)$|"
    r"(?:e|ev|evt|event)\.target\.(?:value|files\[0\]\.name)$)")
ARCHIVE_LIB_RE = re.compile(r"""['"](?:unzip|unzipper|tar-stream|tar|yauzl|adm-zip|decompress-zip|node-stream-zip)['"]""")
SEARCH_PARAMS_RE = re.compile(r"searchParams\s*\.\s*(?:get|getAll)\s*\(|URLSearchParams\(")

SANITIZERS = {"parseInt", "parseFloat", "Number", "Boolean", "encodeURIComponent", "encodeURI", "escape",
              "escapeHtml", "basename", "isNaN", "isFinite", "includes", "startsWith", "endsWith", "test",
              "has", "indexOf", "isValid", "isUUID", "isInt", "isEmail", "toNumber", "BigInt", "sanitize",
              "purify", "stringify_safe", "ObjectId", "isValidObjectId"}
SANITIZER_NAME_RE = re.compile(r"(?i)^(?:sanitiz|validat|escape|encode|clean|safe|whitelist|allowlist|normaliz\w*path)")
STRING_BUILDERS = {"join", "resolve", "format", "concat", "String", "toString", "trim", "trimStart", "trimEnd",
                   "toLowerCase", "toUpperCase", "replace", "replaceAll", "slice", "substring", "substr", "split",
                   "decodeURIComponent", "decodeURI", "stringify", "from", "padStart", "padEnd", "normalize",
                   "at", "flat", "map", "filter", "dirname", "relative", "toNamespacedPath", "realpathSync", "realpath",
                   "unescape", "sprintf", "printf", "trimLeft", "trimRight"}
# parse(x) keeps the taint of x for these libraries: JSON.parse(req.body.s), require("query-string").parse(req.url)
PARSE_RECV_RE = re.compile(r"(?:^|[.(/\"'`-])(?:url|querystring|querystringify|qs|JSON|query-string|queryString|yaml|YAML)[\"'`)]*$")
# callbacks whose first parameter receives the (tainted) receiver value or its elements
# calls whose errors do not quote their arguments
NO_THROW_ON_INPUT = {"assign", "pick", "omit", "join", "val", "text", "attr", "setItem", "getItem", "push", "concat",
                     "keys", "values", "entries", "log", "info", "warn", "error", "debug"}
CALLBACK_METHODS = {"then", "forEach", "map", "filter", "some", "every", "find", "findIndex", "flatMap"}
UPLOAD_ORIGIN_RE = re.compile(r"'(?:req|request|ctx(?:\??\.request)?)\??\.files?\b")  # origin text of an uploaded-file object
NON_PROPAGATING = {"length", "size"}
COMPARISON_OPS = {"==", "===", "!=", "!==", "<", ">", "<=", ">=", "&&", "||", "instanceof", "in"}


def parser_for(path: Path):
    return PARSERS.get(path.suffix.lower(), PARSERS[".js"])


def callee(call, src: bytes) -> tuple[str, str]:
    """(receiver_text, name) of a call/new expression."""
    fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
    if fn is None:
        return "", ""
    if fn.type == "member_expression":
        obj = fn.child_by_field_name("object")
        prop = fn.child_by_field_name("property")
        return (node_text(obj, src) if obj is not None else ""), (node_text(prop, src) if prop is not None else "")
    if fn.type in {"identifier", "property_identifier"}:
        return "", node_text(fn, src)
    return node_text(fn, src), ""


def call_args(call) -> list:
    args = call.child_by_field_name("arguments")
    if args is None or args.type == "template_string":
        return []
    return [c for c in args.children if c.is_named and c.type != "comment"]


def is_tagged_template(call) -> bool:
    args = call.child_by_field_name("arguments")
    return args is not None and args.type == "template_string"


def unwrap(expr):
    """Strip TS/JS wrappers that do not change the value: parentheses, await, `as`, `!`, `satisfies`."""
    while expr is not None and expr.type in {"parenthesized_expression", "await_expression", "as_expression",
                                             "non_null_expression", "satisfies_expression", "type_assertion"}:
        inner = [c for c in expr.children if c.is_named and c.type not in {"type_identifier", "predefined_type",
                                                                           "generic_type", "type_annotation"}]
        expr = inner[0] if inner else None
    return expr


def object_props(obj, src: bytes) -> dict:
    """{key: value_node} for an object literal (shorthand `{ secret }` maps key -> identifier)."""
    out = {}
    if obj is None or obj.type != "object":
        return out
    for c in obj.children:
        if c.type == "pair":
            k = c.child_by_field_name("key")
            v = c.child_by_field_name("value")
            if k is not None and v is not None:
                out[node_text(k, src).strip("'\"`")] = v
        elif c.type == "shorthand_property_identifier":
            out[node_text(c, src)] = c
    return out


def collect_const_names(root, src: bytes) -> set[str]:
    """Names bound once to a literal/constant expression and never reassigned in this file."""
    reassigned: set[str] = set()
    decls: list[tuple[str, object]] = []
    for n in iter_nodes(root):
        if n.type in {"assignment_expression", "augmented_assignment_expression"}:
            left = n.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                reassigned.add(node_text(left, src))
        elif n.type == "update_expression":
            arg = n.child_by_field_name("argument")
            if arg is not None and arg.type == "identifier":
                reassigned.add(node_text(arg, src))
        elif n.type == "variable_declarator":
            name = n.child_by_field_name("name")
            value = n.child_by_field_name("value")
            if name is not None and name.type == "identifier" and value is not None:
                decls.append((node_text(name, src), value))
    names: set[str] = set()
    dynamic: set[str] = set()
    for name, value in decls:
        if name not in reassigned and name not in dynamic and is_constant(value, names, src):
            names.add(name)
        else:
            dynamic.add(name)
            names.discard(name)
    return names


def is_constant(expr, consts: set[str], src: bytes) -> bool:
    expr = unwrap(expr)
    if expr is None:
        return False
    t = expr.type
    if t in LITERAL_NODES:
        return True
    if t == "template_string":
        return all(is_constant(_subst_expr(c), consts, src) for c in expr.children if c.type == "template_substitution")
    if t == "binary_expression":
        left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
        return bool(left and right) and is_constant(left, consts, src) and is_constant(right, consts, src)
    if t == "identifier":
        return node_text(expr, src) in consts
    if t == "member_expression":
        prop = expr.child_by_field_name("property")
        obj = expr.child_by_field_name("object")
        txt = node_text(expr, src)
        # SCREAMING_CASE constants and enum-like members (Config.TABLE, Tables.users)
        return bool(prop) and (node_text(prop, src).isupper() or (obj is not None and node_text(obj, src) in consts)
                               or re.match(r"^[A-Z][A-Za-z]+\.[A-Za-z_]+$", txt) is not None)
    return False


def _subst_expr(sub):
    inner = [c for c in sub.children if c.is_named]
    return inner[0] if inner else sub


def dynamic_parts(expr, consts: set[str], src: bytes) -> list[str]:
    expr = unwrap(expr)
    parts: list[str] = []
    if expr is None:
        return parts
    if expr.type == "template_string":
        for c in expr.children:
            if c.type == "template_substitution":
                e = _subst_expr(c)
                if not is_constant(e, consts, src) and not _is_sanitized(e, src):
                    parts.append(node_text(e, src))
    elif expr.type == "binary_expression" and node_text(expr.child_by_field_name("operator"), src) == "+":
        for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
            if side is not None:
                parts.extend(dynamic_parts(side, consts, src))
    elif not is_constant(expr, consts, src):
        parts.append(node_text(expr, src))
    return parts


def _is_sanitized(e, src: bytes) -> bool:
    e = unwrap(e)
    if e is None or e.type != "call_expression":
        return False
    _, name = callee(e, src)
    return name in SANITIZERS or bool(SANITIZER_NAME_RE.match(name or "")) or \
        bool(re.search(r"(?i)escape|quote|identifier|placeholder", name or ""))


def is_string_building(expr, consts: set[str], src: bytes) -> bool:
    expr = unwrap(expr)
    if expr is None:
        return False
    if expr.type == "template_string":
        return bool(dynamic_parts(expr, consts, src))
    if expr.type == "binary_expression" and node_text(expr.child_by_field_name("operator"), src) == "+":
        return bool(dynamic_parts(expr, consts, src))
    return False


def literal_text(expr, src: bytes) -> str:
    """Concatenated literal fragments of a string-building expression (for keyword checks)."""
    expr = unwrap(expr)
    if expr is None:
        return ""
    if expr.type == "string":
        return node_text(expr, src).strip("'\"")
    if expr.type == "template_string":
        return "".join(node_text(c, src) for c in expr.children if c.type == "string_fragment")
    if expr.type == "binary_expression":
        return literal_text(expr.child_by_field_name("left"), src) + " " + literal_text(expr.child_by_field_name("right"), src)
    return ""


# --------------------------------------------------------------------------------------
# Taint
# --------------------------------------------------------------------------------------

def _is_regex_receiver(fn) -> bool:
    """fn is `<regex literal>.exec` or `new RegExp(...).exec`: the match groups are slices of the argument."""
    if fn is None or fn.type != "member_expression":
        return False
    obj = unwrap(fn.child_by_field_name("object"))
    if obj is None:
        return False
    if obj.type == "regex":
        return True
    if obj.type == "new_expression":
        c = obj.child_by_field_name("constructor")
        return c is not None and c.type == "identifier" and c.text == b"RegExp"
    return False


class TaintAnalyzer:
    def __init__(self, root, src: bytes):
        self.root, self.src = root, src
        self.text = src.decode("utf-8", errors="ignore")
        self._cache: dict[tuple, dict] = {}
        self._alias_cache: dict[int, set] = {}
        self.functions: dict[str, list] = {}
        for n in iter_nodes(root):
            if n.type in {"function_declaration", "generator_function_declaration", "method_definition"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    self.functions.setdefault(node_text(name, src), []).append(n)
            elif n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), unwrap(n.child_by_field_name("value"))
                if name is not None and name.type == "identifier" and value is not None and value.type in {
                        "arrow_function", "function_expression", "function"}:
                    self.functions.setdefault(node_text(name, src), []).append(value)
        self._blocked: set[str] = set()
        self._summaries: dict[tuple, set[int]] = {}
        self._busy: set[tuple] = set()
        # Call-site seeding: a same-file helper's parameter is tainted when some caller in this file passes
        # request data in that position ((fn.id, index, mode) -> origin). Single-file: nothing crosses files.
        self.call_seeds: dict[tuple, str] = {}
        self._seeds_ready = not self.functions

    def scope_of(self, node):
        """Enclosing function, or the program node for module-level code (scripts, client bundles)."""
        fn = enclosing(node, FUNCTION_LIKE)
        if fn is None and node.id != self.root.id:
            return self.root
        return fn

    # ---------------------------------------------------------------- request objects
    def request_aliases(self, scope) -> set[str]:
        """Names that hold the framework request object in this scope (req, request, ctx, custom names)."""
        if scope is None:
            return set(REQ_DEFAULT_NAMES)
        if scope.id in self._alias_cache:
            return self._alias_cache[scope.id]
        aliases = set(self.request_aliases(self.scope_of(scope)))
        params = self._params(scope)
        if params and self._is_handler(scope):
            first = params[0]
            if first.type == "identifier":
                aliases.add(node_text(first, self.src))
        self._alias_cache[scope.id] = aliases
        return aliases

    def _params(self, fn) -> list:
        """Parameter name/pattern nodes (identifier, object_pattern, ...) in order."""
        plist = fn.child_by_field_name("parameters") or fn.child_by_field_name("parameter")
        if plist is None:
            return []
        if plist.type == "identifier":  # x => ...
            return [plist]
        out = []
        for c in plist.children:
            if c.type in {"required_parameter", "optional_parameter"}:
                pat = c.child_by_field_name("pattern")
                out.append(pat if pat is not None else c)
            elif c.type in {"identifier", "object_pattern", "array_pattern", "assignment_pattern", "rest_pattern"}:
                out.append(c)
        return out

    def _is_handler(self, fn) -> bool:
        """Route handler: callback of app.get/router.post/fastify.route..., or a Next.js GET/POST export."""
        arg_list = fn.parent
        if arg_list is not None and arg_list.type == "arguments":
            call = arg_list.parent
            if call is not None and call.type == "call_expression":
                recv, name = callee(call, self.src)
                if name in HTTP_VERBS and ROUTER_RECEIVER_RE.match(recv.split(".")[-1] or "app"):
                    return True
        if fn.type == "function_declaration":
            name = fn.child_by_field_name("name")
            return name is not None and node_text(name, self.src) in NEXT_HANDLER_NAMES
        if fn.parent is not None and fn.parent.type == "variable_declarator":
            name = fn.parent.child_by_field_name("name")
            return name is not None and node_text(name, self.src) in NEXT_HANDLER_NAMES
        return False

    def source_of(self, expr, aliases: set[str]) -> str | None:
        """Origin if expr *is* request data (req.query.x, request.json(), searchParams.get(...))."""
        txt = node_text(expr, self.src).replace("?.", ".")
        txt = re.sub(r"\s+", "", txt)
        for a in aliases:
            if re.match(rf"^(?:await)?{re.escape(a)}\.(?:request\.)?(?:{'|'.join(REQ_FIELDS)})\b", txt) or \
                    re.match(rf"^(?:await)?{re.escape(a)}\.(?:get|header|param|json|formData|text)\(", txt):
                return f"HTTP request data '{short(node_text(expr, self.src), 60)}'"
        if SEARCH_PARAMS_RE.search(txt) or CLIENT_SOURCE_RE.match(txt) or ANGULAR_ROUTE_RE.match(txt):
            return f"user-controlled URL data '{short(node_text(expr, self.src), 60)}'"
        if txt.endswith(".getEntries()") and ARCHIVE_LIB_RE.search(self.text):
            return f"archive entries '{short(node_text(expr, self.src), 60)}'"
        if re.fullmatch(r"(?:window\.|document\.|globalThis\.)?location", txt):
            return "DOM text read from the page (location object)"
        if DOM_TEXT_RE.match(txt):
            return f"DOM text read from the page '{short(node_text(expr, self.src), 60)}'"
        if BROWSER_INPUT_RE.match(txt):
            return f"pasted / dropped content '{short(node_text(expr, self.src), 60)}'"
        return None

    # ---------------------------------------------------------------- propagation
    def tainted(self, scope, mode: str = "any") -> dict[str, str]:
        if scope is None:
            return {}
        key = (scope.id, mode)
        self._ensure_seeds()
        if key in self._cache:
            return self._cache[key]
        parent = self.scope_of(scope)
        taint = dict(self.tainted(parent, mode)) if parent is not None else {}
        taint.update(self._seed(scope, mode))
        self._cache[key] = taint
        body = scope.child_by_field_name("body") or scope
        self._propagate(body, taint, mode, self.request_aliases(scope))
        self._cache[key] = taint
        return taint

    def _local_callees(self, call) -> list:
        """Same-file function declarations a call may reach (plain `f(x)` or `this.f(x)`, arity-compatible)."""
        recv, name = callee(call, self.src)
        if call.type != "call_expression" or (recv and recv != "this"):
            return []
        argc = len(call_args(call))
        return [m for m in self.functions.get(name, []) if len(self._params(m)) >= argc]

    def _ensure_seeds(self):
        if self._seeds_ready:
            return
        self._seeds_ready = True  # set first: tainted() below re-enters _seed()
        calls = [n for n in iter_nodes(self.root) if n.type == "call_expression" and self._local_callees(n)]
        for _ in range(3):  # small fixed point: helper -> helper chains
            self._cache.clear()
            seeds: dict[tuple, str] = {}
            for call in calls:
                scope = self.scope_of(call)
                if scope is None:
                    continue
                name = callee(call, self.src)[1]
                args = call_args(call)
                for mode in ("any", "leading"):
                    taint, aliases = self.tainted(scope, mode), self.request_aliases(scope)
                    for m in self._local_callees(call):
                        for i, a in enumerate(args):
                            if a.type == "spread_element" or (m.id, i, mode) in seeds:
                                continue
                            o = (self.leading_taint(a, taint, aliases) if mode == "leading"
                                 else self.expr_taint(a, taint, aliases))
                            if o:
                                seeds[(m.id, i, mode)] = f"{o} -> passed to {name}() at line {line_of(call)}"
            if seeds == self.call_seeds:
                break
            self.call_seeds = seeds
        self._cache.clear()

    def _seed(self, scope, mode: str = "any") -> dict[str, str]:
        out = {}
        for i, prm in enumerate(self._params(scope)):
            hit = self.call_seeds.get((scope.id, i, mode))
            if hit and prm.type == "identifier":
                out[node_text(prm, self.src)] = hit
        # NestJS: @Body() dto, @Query('q') q, @Param('id') id
        if scope.type == "method_definition":
            plist = scope.child_by_field_name("parameters")
            for c in (plist.children if plist is not None else []):
                if c.type not in {"required_parameter", "optional_parameter"}:
                    continue
                decos = [node_text(d, self.src) for d in c.children if d.type == "decorator"]
                pat = c.child_by_field_name("pattern")
                if pat is not None and pat.type == "identifier" and any(
                        re.match(rf"@(?:{'|'.join(NEST_PARAM_DECORATORS)})\(", d) for d in decos):
                    out[node_text(pat, self.src)] = f"request parameter '{node_text(pat, self.src)}' ({decos[0][:30]})"
        # Angular: route.queryParams.subscribe(p => ...), route.params.pipe(map(p => ...))
        if scope.type in {"arrow_function", "function_expression"} and self._is_route_callback(scope):
            params = self._params(scope)
            if params:
                label = "route data (Angular ActivatedRoute)"
                if params[0].type == "identifier":
                    out[node_text(params[0], self.src)] = label
                elif params[0].type == "object_pattern":
                    for name in self._pattern_names(params[0]):
                        out[name] = label
        # Callbacks of tainted values: tainted.forEach(x => ...), load(req.query.p).then(v => ...)
        if scope.type in {"arrow_function", "function_expression", "function"}:
            recv_node = self._callback_receiver(scope)
            params = self._params(scope)
            if recv_node is not None and params:
                parent = self.scope_of(scope)
                ptaint = self.tainted(parent, mode) if parent is not None else {}
                paliases = self.request_aliases(parent)
                origin = (self.leading_taint(recv_node, ptaint, paliases) if mode == "leading"
                          else self.expr_taint(recv_node, ptaint, paliases))
                if origin:
                    for name in ([node_text(params[0], self.src)] if params[0].type == "identifier"
                                 else self._pattern_names(params[0])):
                        out[name] = origin
        # Archive extraction: .on('entry', entry => ...) of unzip / unzipper / tar-stream / yauzl: the entry name is attacker data
        if scope.type in {"arrow_function", "function_expression", "function"} and ARCHIVE_LIB_RE.search(self.text):
            call = scope.parent.parent if scope.parent is not None and scope.parent.type == "arguments" else None
            if call is not None and call.type == "call_expression":
                crecv, cname = callee(call, self.src)
                cargs = call_args(call)
                if cname == "on" and len(cargs) >= 2 and node_text(cargs[0], self.src).strip("'\"`") == "entry" and                         cargs[1].id == scope.id and self._params(scope) and self._params(scope)[0].type == "identifier":
                    out[node_text(self._params(scope)[0], self.src)] = "archive entry (name chosen by whoever built the archive)"
        # Handler destructuring the request: ({ query, body }) => ...
        if self._is_handler(scope):
            params = self._params(scope)
            if params and params[0].type == "object_pattern":
                for name in self._pattern_names(params[0]):
                    if name in REQ_FIELDS:
                        out[name] = f"HTTP request data '{name}'"
        return out

    def _callback_receiver(self, fn):
        """Receiver expression `r` when `fn` is the callback in `r.then(fn)` / `r.forEach(fn)` / `r.map(fn)` ..."""
        arg_list = fn.parent
        if arg_list is None or arg_list.type != "arguments" or arg_list.parent is None or \
                arg_list.parent.type != "call_expression":
            return None
        call = arg_list.parent
        f = call.child_by_field_name("function")
        if f is None or f.type != "member_expression":
            return None
        if node_text(f.child_by_field_name("property"), self.src) not in CALLBACK_METHODS:
            return None
        if call_args(call) and call_args(call)[0].id != fn.id:
            return None  # only the first argument is the value callback
        return f.child_by_field_name("object")

    def _is_route_callback(self, fn) -> bool:
        """Callback of subscribe / map / switchMap / tap on an ActivatedRoute observable."""
        arg_list = fn.parent
        for _ in range(2):  # callback -> map(...) -> pipe(...)
            if arg_list is None or arg_list.type != "arguments" or arg_list.parent is None                     or arg_list.parent.type != "call_expression":
                return False
            call = arg_list.parent
            recv, name = callee(call, self.src)
            if recv:
                if name not in {"subscribe", "pipe"}:
                    return False
                return bool(ANGULAR_ROUTE_RE.match(re.sub(r"\s+", "", recv.replace("?.", "."))))
            if name not in {"map", "switchMap", "mergeMap", "tap", "filter"}:
                return False
            arg_list = call.parent
        return False

    def _pattern_names(self, pat) -> list[str]:
        names = []
        for n in iter_nodes(pat):
            if n.type in {"shorthand_property_identifier_pattern", "identifier"} and \
                    (n.parent is None or n.parent.type != "pair_pattern" or n.parent.child_by_field_name("value") is not None):
                if n.parent is not None and n.parent.type == "pair_pattern" and n.parent.child_by_field_name("key") is not None \
                        and n.parent.child_by_field_name("key").id == n.id:
                    continue
                names.append(node_text(n, self.src))
        return names

    def _propagate(self, body, taint: dict, mode: str, aliases: set[str]):
        for n in iter_nodes(body, FUNCTION_LIKE):
            if n is not body and n.type in FUNCTION_LIKE:
                continue
            if n.type == "variable_declarator":
                name, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if name is None or value is None:
                    continue
                if name.type == "identifier":
                    self._assign(taint, node_text(name, self.src), value, mode, aliases)
                elif name.type in {"object_pattern", "array_pattern"}:
                    origin = self.expr_taint(value, taint, aliases)
                    for pn in self._pattern_names(name):
                        if origin:
                            taint[pn] = origin
                        else:
                            taint.pop(pn, None)
            elif n.type == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    self._assign(taint, node_text(left, self.src), right, mode, aliases)
            elif n.type == "catch_clause":
                param = n.child_by_field_name("parameter")
                if param is not None and param.type == "identifier":
                    origin = self._exception_origin(n, taint, aliases)
                    if origin:
                        taint[node_text(param, self.src)] = origin
                    else:
                        taint.pop(node_text(param, self.src), None)
            elif n.type in {"for_in_statement"}:
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is not None and right is not None:
                    origin = self.expr_taint(right, taint, aliases)
                    for pn in ([node_text(left, self.src)] if left.type == "identifier" else self._pattern_names(left)):
                        if origin:
                            taint[pn] = origin

    def _exception_origin(self, catch, taint, aliases) -> str | None:
        """Origin of the caught error when the `try` body passes tainted data to a call (the error text usually
        quotes the input: JSON.parse(x), a parser, a validator). Output / logging calls are ignored."""
        try_stmt = catch.parent
        body = try_stmt.child_by_field_name("body") if try_stmt is not None else None
        if body is None:
            return None
        for c in iter_nodes(body, FUNCTION_LIKE):
            if c.type != "call_expression":
                continue
            recv, name = callee(c, self.src)
            if recv.split(".")[0] in {"console", "logger", "log", "res", "response", "reply", "localStorage",
                                      "sessionStorage"} or name in NO_THROW_ON_INPUT or \
                    name in SANITIZERS or SANITIZER_NAME_RE.match(name or ""):
                continue
            for a in call_args(c):
                hit = self.expr_taint(a, taint, aliases)
                if hit:
                    return f"exception raised by {name or 'a call'}() on {hit}"
        return None

    def _assign(self, taint, name, value, mode, aliases):
        if name in self._blocked:
            taint.pop(name, None)
            return
        origin = (self.leading_taint(value, taint, aliases) if mode == "leading"
                  else self.expr_taint(value, taint, aliases))
        if origin:
            taint[name] = origin
        else:
            taint.pop(name, None)

    def tainted_excluding(self, scope, mode: str, blocked: set[str]) -> dict[str, str]:
        """Taint for scope where `blocked` names (validated by a guard) never propagate. Not cached."""
        if not blocked:
            return self.tainted(scope, mode)
        parent = self.scope_of(scope)
        taint = dict(self.tainted(parent, mode)) if parent is not None else {}
        taint.update(self._seed(scope, mode))
        for b in blocked:
            taint.pop(b, None)
        self._blocked = blocked
        try:
            self._propagate(scope.child_by_field_name("body") or scope, taint, mode, self.request_aliases(scope))
        finally:
            self._blocked = set()
        return taint

    def aliases_at(self, node) -> set[str]:
        return self.request_aliases(self.scope_of(node))

    def taint_at(self, node, expr, mode: str = "any") -> str | None:
        scope = self.scope_of(node)
        aliases = self.request_aliases(scope)
        taint = self.tainted(scope, mode) if scope is not None else {}
        return (self.leading_taint(expr, taint, aliases) if mode == "leading"
                else self.expr_taint(expr, taint, aliases))

    def expr_taint(self, expr, taint: dict, aliases: set[str]) -> str | None:
        expr = unwrap(expr)
        if expr is None:
            return None
        t = expr.type
        if t in LITERAL_NODES:
            return None
        if t == "identifier":
            nm = node_text(expr, self.src)
            return None if nm in self._blocked else taint.get(nm)
        if t in {"member_expression", "subscript_expression"}:
            prop = expr.child_by_field_name("property")
            if t == "member_expression" and prop is not None and node_text(prop, self.src) in {"path", "filepath", "tempFilePath"}:
                # multer / express-fileupload store uploads at a server-generated path; only the client names
                # (originalname, name, filename of the form field) are attacker-controlled
                up = self.expr_taint(expr.child_by_field_name("object"), taint, aliases)
                if up and UPLOAD_ORIGIN_RE.search(up):
                    return None
            src_hit = self.source_of(expr, aliases)
            if src_hit:
                return src_hit
            if prop is not None and node_text(prop, self.src) in NON_PROPAGATING:
                return None
            obj = expr.child_by_field_name("object")
            return self.expr_taint(obj, taint, aliases) if obj is not None else None
        if t in {"call_expression", "new_expression"}:
            src_hit = self.source_of(expr, aliases)
            if src_hit:
                return src_hit
            recv, name = callee(expr, self.src)
            if name in SANITIZERS or SANITIZER_NAME_RE.match(name or "") or recv.split(".")[-1] in {"validator", "DOMPurify", "xss", "sanitizeHtml"}:
                return None
            if name == "join" and call_args(expr) and node_text(call_args(expr)[0], self.src).strip("'\"`") in {"/", "\\"} \
                    and expr.parent is not None and expr.parent.type == "arguments" and expr.parent.parent is not None:
                outer = expr.parent.parent
                oargs = call_args(outer)
                if outer.type == "call_expression" and callee(outer, self.src)[1] == "join" and len(oargs) >= 2 \
                        and oargs[0].id != expr.id:
                    return None  # path.join(base, path.join('/', p)): the inner join roots p, so ../ cannot climb out of base
            fn = expr.child_by_field_name("function")
            if fn is not None and fn.type == "member_expression":
                hit = self.expr_taint(fn.child_by_field_name("object"), taint, aliases)
                if hit and name not in {"test", "includes", "startsWith", "endsWith", "has", "indexOf", "match"}:
                    return hit
            args = call_args(expr)
            if name in STRING_BUILDERS or (t == "new_expression" and name in {"URL", "String"}) or \
                    (name == "parse" and PARSE_RECV_RE.search(recv)) or \
                    (name == "exec" and _is_regex_receiver(fn)):  # url.parse(req.url, true), /#(.*)/.exec(location.href)
                for a in args:
                    hit = self.expr_taint(a, taint, aliases)
                    if hit:
                        return hit
            for m in self.functions.get(name, []) if not recv or recv == "this" else []:
                for i in self.returns_param(m):
                    if i < len(args):
                        hit = self.expr_taint(args[i], taint, aliases)
                        if hit:
                            return f"{hit} -> returned by {name}()"
                src_hit = self.returns_source(m)
                if src_hit:
                    return f"{src_hit} -> returned by {name}()"
            return None
        if t == "template_string":
            for c in expr.children:
                if c.type == "template_substitution":
                    hit = self.expr_taint(_subst_expr(c), taint, aliases)
                    if hit:
                        return hit
            return None
        if t == "binary_expression":
            op = node_text(expr.child_by_field_name("operator"), self.src)
            # JS logical operators return an operand, not a boolean: `req.body.email || ''` is the request value.
            if op in {"||", "??"}:
                for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
                    hit = self.expr_taint(side, taint, aliases) if side is not None else None
                    if hit:
                        return hit
                return None
            if op == "&&":
                right = expr.child_by_field_name("right")
                return self.expr_taint(right, taint, aliases) if right is not None else None
            if op in COMPARISON_OPS:
                return None
        if t == "unary_expression":
            return None
        if t == "ternary_expression":
            cons = expr.child_by_field_name("consequence")
            if cons is not None and self._allowlist_pick(expr.child_by_field_name("condition"), cons):
                cons = None  # ['jpg', 'png'].includes(x) ? x : 'jpg' only yields a listed literal
            for b in (cons, expr.child_by_field_name("alternative")):
                hit = self.expr_taint(b, taint, aliases) if b is not None else None
                if hit:
                    return hit
            return None
        if t in FUNCTION_LIKE or t == "object":
            return None
        for c in expr.children:
            if c.is_named:
                hit = self.expr_taint(c, taint, aliases)
                if hit:
                    return hit
        return None

    def _allowlist_pick(self, cond, value) -> bool:
        """cond is `[<string literals>].includes(E)` (or a Set literal .has(E)) and value is the same E."""
        cond = unwrap(cond)
        if cond is None or cond.type != "call_expression":
            return False
        fn = cond.child_by_field_name("function")
        args = call_args(cond)
        if fn is None or fn.type != "member_expression" or len(args) != 1:
            return False
        if node_text(fn.child_by_field_name("property"), self.src) not in {"includes", "has"}:
            return False
        obj = unwrap(fn.child_by_field_name("object"))
        if obj is not None and obj.type == "new_expression":
            obj = next((a for a in call_args(obj)), None)
        if obj is None or obj.type != "array" or not obj.named_children or \
                not all(c.type == "string" for c in obj.named_children):
            return False
        norm = lambda n: re.sub(r"\s+", "", node_text(n, self.src))  # noqa: E731
        return norm(args[0]) == norm(unwrap(value))

    def leading_taint(self, expr, taint: dict, aliases: set[str]) -> str | None:
        """Origin if request data controls the start of the value (URL scheme/host)."""
        expr = unwrap(expr)
        if expr is None:
            return None
        t = expr.type
        if t in {"identifier", "member_expression", "subscript_expression", "call_expression"} and \
                re.match(r"^(?:(?:req|request|ctx)\.(?:originalUrl|url|path|baseUrl)|(?:window\.|document\.)?location\.(?:href|pathname|origin)|document\.URL)\b", node_text(expr, self.src)):
            return None  # path of this server's own request: same origin
        if t == "member_expression":  # new URL(a, b).href follows the URL's origin; .pathname/.search never do
            obj, prop = unwrap(expr.child_by_field_name("object")), expr.child_by_field_name("property")
            if obj is not None and obj.type == "new_expression" and callee(obj, self.src)[1] == "URL" and prop is not None:
                p = node_text(prop, self.src)
                return self.leading_taint(obj, taint, aliases) if p in {"href", "origin", "host", "hostname"} else None
        if t in {"identifier", "member_expression", "subscript_expression"}:
            return self.expr_taint(expr, taint, aliases)
        if t == "template_string":
            for c in expr.children:
                if c.type == "template_substitution":
                    return self.expr_taint(_subst_expr(c), taint, aliases)
                if c.type == "string_fragment" and node_text(c, self.src).strip():
                    return None
            return None
        if t == "binary_expression":
            op = node_text(expr.child_by_field_name("operator"), self.src)
            if op == "+":
                return self.leading_taint(expr.child_by_field_name("left"), taint, aliases)
            if op in {"||", "??"}:
                for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
                    hit = self.leading_taint(side, taint, aliases)
                    if hit:
                        return hit
            return None
        if t == "ternary_expression":
            for b in (expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")):
                hit = self.leading_taint(b, taint, aliases) if b is not None else None
                if hit:
                    return hit
            return None
        if t in {"new_expression", "call_expression"}:
            recv, name = callee(expr, self.src)
            args = call_args(expr)
            if name == "URL" and args:
                # new URL(path, base): an absolute path decides the origin; a relative literal path leaves it to base
                hit = self.leading_taint(args[0], taint, aliases)
                a0 = unwrap(args[0])
                if not hit and len(args) > 1 and a0 is not None and a0.type == "string" and \
                        not re.match(r"^['\"]\s*(?:[a-zA-Z][\w+.-]*:|//)", node_text(a0, self.src)):
                    hit = self.leading_taint(args[1], taint, aliases)
                return hit
            src_hit = self.source_of(expr, aliases)
            if src_hit:
                return src_hit
            fn = expr.child_by_field_name("function")
            if name in {"toString", "trim", "toLowerCase", "replace", "String"} and fn is not None:
                target = fn.child_by_field_name("object") if fn.type == "member_expression" else (args[0] if args else None)
                return self.leading_taint(target, taint, aliases) if target is not None else None
            for m in self.functions.get(name, []) if not recv else []:
                for i in self.returns_param(m, "leading"):
                    if i < len(args):
                        hit = self.leading_taint(args[i], taint, aliases)
                        if hit:
                            return f"{hit} -> returned by {name}()"
        return None

    def returns_source(self, fn) -> str | None:
        """Origin when a same-file helper returns request / URL data on its own (no parameter involved)."""
        key = (fn.id, "source")
        if key in self._summaries:
            return self._summaries[key]
        if key in self._busy:
            return None
        self._busy.add(key)
        out = None
        body = fn.child_by_field_name("body")
        if body is not None:
            aliases = self.request_aliases(fn)
            taint: dict[str, str] = {}
            self._propagate(body, taint, "any", aliases)
            rets = [body] if body.type != "statement_block" else [
                r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            for r in rets:
                val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                out = self.expr_taint(val, taint, aliases) if val is not None else None
                if out:
                    break
        self._busy.discard(key)
        self._summaries[key] = out
        return out

    def returns_param(self, fn, mode: str = "any") -> set[int]:
        key = (fn.id, mode)
        if key in self._summaries:
            return self._summaries[key]
        if key in self._busy:
            return set()
        self._busy.add(key)
        out: set[int] = set()
        body = fn.child_by_field_name("body")
        params = self._params(fn)
        if body is not None:
            for i, prm in enumerate(params):
                if prm.type != "identifier":
                    continue
                taint = {node_text(prm, self.src): "#param"}
                self._propagate(body, taint, "any", set())
                rets = [body] if body.type not in {"statement_block"} else [
                    r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
                for r in rets:
                    val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                    check = self.leading_taint if mode == "leading" else self.expr_taint
                    if val is not None and check(val, taint, set()):
                        out.add(i)
                        break
        self._busy.discard(key)
        self._summaries[key] = out
        return out

    def _exits(self, node) -> bool:
        """The branch leaves the function / loop (return, throw, break, continue, process.exit, a response call)."""
        for n in iter_nodes(node, FUNCTION_LIKE):
            if n.type in {"return_statement", "throw_statement", "break_statement", "continue_statement"}:
                return True
            if n.type == "call_expression":
                recv, name = callee(n, self.src)
                if name in {"next", "exit", "abort", "sendStatus", "redirect", "end", "send", "json", "status"} and                         (not recv or recv.split(".")[0] in {"res", "response", "reply", "ctx", "process"}):
                    return True
        return False

    def guard_applies(self, node, cond, at) -> bool:
        """Does the check `node` (an if/while with condition `cond`) protect the position `at`?
        Inside its branches (not the branch the check rejects), or after it when a branch leaves the function."""
        if node.start_byte <= at.start_byte and at.end_byte <= node.end_byte:
            ctext = re.sub(r"\s+", "", node_text(cond, self.src))
            simple = not re.search(r"\|\||&&", ctext) and not re.search(r"indexOf\(.*\)(?:[=!]=|[<>])", ctext)
            neg = re.match(r"^\(+!(?!=)", ctext) is not None
            # a deny-list check (`p.includes('..')`, `p.startsWith('.')`) rejects when TRUE, an allow-list check when FALSE
            deny = re.search(r"\.(?:startsWith|includes|indexOf)\(['\"]\.{1,2}", ctext) is not None
            if simple and neg != deny and node.type == "if_statement":
                cons = node.child_by_field_name("consequence")
                if cons is not None and cons.start_byte <= at.start_byte and at.end_byte <= cons.end_byte:
                    return False  # `if (!isSafe(p)) { use(p) }`: wrong polarity
            return True
        if node.end_byte > at.start_byte:
            return False
        if node.type == "while_statement":
            return True
        cons, alt = node.child_by_field_name("consequence"), node.child_by_field_name("alternative")
        if alt is not None:
            return True
        if cons is None or not self._exits(cons):
            return False
        # `if (next.startsWith('/')) { ...; return }`: the code after it is the path that failed the check
        ctext = re.sub(r"\s+", "", node_text(cond, self.src))
        positive_safe = not re.match(r"^\(+!(?!=)", ctext) and re.search(r"\.startsWith\(|\bis[A-Z]\w*\(", ctext)
        if not positive_safe:
            return True
        # allowed branch (uses the checked value, then leaves) vs rejecting branch (never touches the value)
        names = {node_text(i, self.src) for i in iter_nodes(cond) if i.type == "identifier"}
        used = {node_text(i, self.src) for i in iter_nodes(cons) if i.type == "identifier"}
        return not (names & used)

    def guarded_names(self, scope, patterns, at=None) -> set[str]:
        """Names mentioned by a check that matches `patterns`. With `at`, only checks that protect that position."""
        if scope is None:
            return set()
        body = scope.child_by_field_name("body") or scope
        guarded = set()
        for n in iter_nodes(body, FUNCTION_LIKE):
            cond = None
            if n.type in {"if_statement", "while_statement"}:
                cond = n.child_by_field_name("condition")
                if cond is not None and at is not None and not self.guard_applies(n, cond, at):
                    continue
            elif n.type == "call_expression":
                _, name = callee(n, self.src)
                if re.match(r"(?i)^(?:validate|assert|ensure|check|guard)", name or ""):
                    cond = n
                    if at is not None and n.end_byte > at.start_byte and not (
                            n.start_byte <= at.start_byte and at.end_byte <= n.end_byte):
                        continue
            if cond is None:
                continue
            ctext = node_text(cond, self.src)
            if any(p.search(ctext) for p in patterns):
                for idn in iter_nodes(cond):
                    if idn.type == "identifier":
                        guarded.add(node_text(idn, self.src))
        return guarded


def module_bindings(root, src: bytes, modules: set[str]) -> tuple[set[str], set[str]]:
    """(namespace_names, imported_function_names) bound to any of `modules` via import/require."""
    ns, funcs = set(), set()
    mod_re = re.compile(r"^['\"](?:node:)?(" + "|".join(re.escape(m) for m in modules) + r")['\"]$")
    for n in iter_nodes(root):
        if n.type == "import_statement":
            source = n.child_by_field_name("source")
            if source is None or not mod_re.match(node_text(source, src)):
                continue
            for c in iter_nodes(n):
                if c.type == "namespace_import" or (c.type == "identifier" and c.parent is not None and c.parent.type == "import_clause"):
                    ident = c if c.type == "identifier" else next((x for x in c.children if x.type == "identifier"), None)
                    if ident is not None:
                        ns.add(node_text(ident, src))
                elif c.type == "import_specifier":
                    alias = c.child_by_field_name("alias") or c.child_by_field_name("name")
                    if alias is not None:
                        funcs.add(node_text(alias, src))
        elif n.type == "variable_declarator":
            value = unwrap(n.child_by_field_name("value"))
            name = n.child_by_field_name("name")
            if value is None or name is None:
                continue
            req = value
            if req.type == "member_expression":  # require('child_process').exec
                req = req.child_by_field_name("object")
            if req is None or req.type != "call_expression" or callee(req, src)[1] != "require":
                continue
            args = call_args(req)
            if not args or not mod_re.match(node_text(args[0], src)):
                continue
            if name.type == "identifier":
                if value.type == "member_expression":
                    funcs.add(node_text(name, src))
                else:
                    ns.add(node_text(name, src))
            elif name.type == "object_pattern":
                for c in iter_nodes(name):
                    if c.type in {"shorthand_property_identifier_pattern"}:
                        funcs.add(node_text(c, src))
                    elif c.type == "pair_pattern":
                        v = c.child_by_field_name("value")
                        if v is not None:
                            funcs.add(node_text(v, src))
    return ns, funcs


TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "cypress", "playwright", "__mocks__",
             "fixtures", "mocks", "stories", "storybook", "evaluations", "evals"}
TEST_DIR_RE = re.compile(r"^(?:[\w.@-]+[-_])?test[-_]?(?:utils|helpers|support)$|"
                         r"^(?:api|app|e2e|unit|integration|acceptance|functional|smoke|nodes|playwright|cypress)"
                         r"[-_](?:tests?|testing)$")


def is_test_file(path: Path) -> bool:
    parts = {p.lower() for p in path.parts}
    if parts & TEST_DIRS:
        return True
    # test packages and helpers: app-tests/, integration-tests/, frontend-test-utils/, test-helpers/
    if any(TEST_DIR_RE.fullmatch(p.lower()) for p in path.parts[-5:-1]):  # nearest folders only, in order
        return True
    name = path.name.lower()
    if re.match(r"^(?:playwright|vitest|jest|cypress|karma)(?:\.\w+)?\.config\.[cm]?[jt]s$", name):
        return True
    return bool(re.search(r"[.-](?:test|spec|e2e|e2e-spec|stories|story)s?\.[cm]?[jt]sx?$", name)) or \
        bool(re.search(r"test[-_.]?utils|testutils|\.mock\.|\.fixture\.|seed(?:er|s)?\.[cm]?[jt]s$", name)) or \
        bool(re.search(r"^(?:vitest|jest|karma|playwright)[.\-_]?\w*[.\-_]?setup|^setup[-_.]?(?:tests?|files?|vitest|jest)\b|"
                       r"(?:test|mock|fixture|stub)[-_]?servers?\.[cm]?[jt]sx?$", name))
