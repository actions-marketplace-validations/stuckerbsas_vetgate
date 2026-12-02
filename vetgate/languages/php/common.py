"""PHP parsing helpers and a per-function taint analyzer.

Taint model (single file, per function / method / closure, plus the top-level script scope):
- Sources: $_GET/$_POST/$_REQUEST/$_COOKIE/$_FILES, $_SERVER['HTTP_*'|'QUERY_STRING'|'REQUEST_URI'|'PHP_SELF'],
  file_get_contents('php://input'), Laravel $request->input/query/get/all/post/cookie/header/json(),
  request('x') / request()->input(), Request::input/query/get/all, Symfony $request->query|request|cookies->get().
- Propagation: assignments (flow-ordered, a later clean assignment kills), `.`, `??`, ternaries, interpolated
  strings and heredocs, and well-known string builders (sprintf, implode, trim, str_replace, base64_decode...).
- Killed by casts to int/float/bool, intval/floatval/htmlspecialchars/escapeshellarg/basename/json_encode...,
  functions named sanitize/escape/validate/clean/quote, and variables validated anywhere in the function with
  in_array/is_numeric/ctype_*/preg_match/filter_var/array_key_exists.
- A superglobal read (`$_GET['id']`) passed to such a validator is cleared only in the same scope (function /
  method / closure; top-level code is its own scope), only after the validator call in source order, and only
  where the validator's result guards the read (TaintAnalyzer._guard_regions): the consequence of
  `if (valid(x))`, the rest of the block after `if (!valid(x)) { exit/return/throw/die/break/continue }`,
  `valid(x) or die` / `|| exit` / `or throw`, the right side of `valid(x) && ...` and the true branch of a
  ternary. A discarded or stored result, the else branch of `if (valid(x))`, and a negated check whose body does
  not leave the block clear nothing. Function-wide validation of plain variables is unchanged.
"""
import re

import tree_sitter as ts
import tree_sitter_php as tsphp

from ...core import make_finding  # noqa: F401

PHP = ts.Language(tsphp.language_php())
parser = ts.Parser(PHP)

FUNCTION_LIKE = {"function_definition", "method_declaration", "anonymous_function", "arrow_function",
                 "anonymous_function_creation_expression"}
SUPERGLOBALS = {"_GET", "_POST", "_REQUEST", "_COOKIE", "_FILES"}
BLOCK_TYPES = {"compound_statement", "colon_block", "case_statement", "default_statement", "program"}
SERVER_KEY_RE = re.compile(r"^(?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)$")
REQUEST_RECV_RE = re.compile(r"(?i)^\$(?:this->)?request$|^\$req$|^request\(\)$|^\$this->request$")
REQUEST_METHODS = {"input", "query", "get", "all", "post", "cookie", "header", "json", "string", "str", "only",
                   "except", "getContent", "route"}
SYMFONY_BAGS = {"query", "request", "cookies", "headers", "attributes", "files"}
BUILDERS = {"sprintf", "vsprintf", "implode", "join", "trim", "ltrim", "rtrim", "strtolower", "strtoupper",
            "str_replace", "str_ireplace", "substr", "mb_substr", "urldecode", "rawurldecode", "base64_decode",
            "str_pad", "ucfirst", "lcfirst", "ucwords", "stripslashes", "strval", "str_repeat", "nl2br",
            "preg_replace", "array_merge", "mb_strtolower", "mb_strtoupper", "gzuncompress", "gzinflate",
            "hex2bin", "html_entity_decode", "strrev", "wordwrap", "current", "reset", "end", "array_pop",
            "array_shift", "array_values", "json_decode", "explode", "str_split", "array_map", "array_filter", "array_slice"}
SANITIZERS = {"intval", "floatval", "boolval", "abs", "absint", "count", "strlen", "mb_strlen", "htmlspecialchars",
              "htmlentities", "e", "esc_html", "esc_attr", "esc_url", "esc_js", "esc_sql", "escapeshellarg",
              "escapeshellcmd", "basename", "json_encode", "md5", "sha1", "hash", "crc32", "password_hash",
              "filter_var", "preg_quote", "mysqli_real_escape_string",
              "real_escape_string", "pg_escape_string", "pg_escape_literal", "sqlite_escape_string",
              "urlencode", "rawurlencode", "http_build_query", "is_numeric", "ctype_digit",
              "in_array", "array_key_exists", "isset", "empty", "uniqid", "number_format", "round", "max", "min",
              "sanitize_text_field", "sanitize_key", "sanitize_file_name", "wp_kses", "wp_kses_post",
              "quote", "quoteIdentifier", "quoteName", "escape", "bin2hex", "date", "strtotime", "mktime", "checkdate",
              "array_key_exists",
              "serialize", "var_export", "print_r", "gettype", "get_class", "spl_object_hash", "array_keys"}
SANITIZER_NAME_RE = re.compile(r"(?i)^(?:sanitiz|validat|escape|esc_|encode|clean|safe|whitelist|allowlist|quote)")
VALIDATOR_NAME_RE = re.compile(r"(?i)^(?:wp_)?(?:check|valid|verify|is_valid|is_allowed|is_safe|assert_valid)")
VALIDATORS = {"in_array", "is_numeric", "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "preg_match",
              "filter_var", "array_key_exists", "is_int", "is_integer", "checkdate", "array_search", "settype"}
CAST_KILL_RE = re.compile(r"(?i)^\(\s*(?:int|integer|float|double|bool|boolean)\s*\)")


def node_text(n, src: bytes) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", errors="ignore") if n is not None else ""


def line_of(n) -> int:
    return n.start_point[0] + 1


def iter_nodes(root):
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def enclosing(node, types):
    n = node.parent
    while n is not None:
        if n.type in types:
            return n
        n = n.parent
    return None


def call_name(call, src: bytes) -> tuple[str, str]:
    """(receiver text, callee name). Receiver is '' for plain functions, 'Class::' text for static calls."""
    if call.type == "function_call_expression":
        fn = call.child_by_field_name("function")
        name = node_text(fn, src).lstrip("\\")
        return "", name.rsplit("\\", 1)[-1]
    if call.type in {"member_call_expression", "nullsafe_member_call_expression"}:
        return node_text(call.child_by_field_name("object"), src), node_text(call.child_by_field_name("name"), src)
    if call.type == "scoped_call_expression":
        return node_text(call.child_by_field_name("scope"), src).lstrip("\\"), node_text(call.child_by_field_name("name"), src)
    return "", ""


CALL_TYPES = {"function_call_expression", "member_call_expression", "nullsafe_member_call_expression",
              "scoped_call_expression"}


def call_args(call) -> list:
    args = call.child_by_field_name("arguments")
    if args is None:  # object_creation_expression has no "arguments" field
        args = next((c for c in call.named_children if c.type == "arguments"), None)
    if args is None:
        return []
    out = []
    for a in args.named_children:
        if a.type == "argument":
            vals = [c for c in a.named_children if c.type != "name"]
            out.append(vals[-1] if vals else a)
        elif a.type != "comment":
            out.append(a)
    return out


def arg_named(call, name: str, src: bytes):
    args = call.child_by_field_name("arguments")
    for a in args.named_children if args is not None else []:
        if a.type == "argument":
            nm = a.child_by_field_name("name")
            if nm is not None and node_text(nm, src) == name:
                vals = [c for c in a.named_children if c.type != "name"]
                return vals[-1] if vals else None
    return None


def var_name(n, src: bytes) -> str | None:
    return node_text(n, src) if n is not None and n.type == "variable_name" else None


def string_value(n, src: bytes) -> str | None:
    """Literal value of a plain (non-interpolated) string, else None."""
    if n is None:
        return None
    if n.type == "string" or (n.type == "encapsed_string" and all(c.type in {"string_content", "escape_sequence"}
                                                                   for c in n.named_children)):
        t = node_text(n, src)
        return t[1:-1] if len(t) >= 2 else ""
    return None


def concat_parts(n) -> list:
    """Flatten `a . b . c` and interpolated strings into ordered parts."""
    if n is None:
        return []
    out, stack = [], [n]
    while stack:
        c = stack.pop()
        if c is None:
            continue
        if c.type == "parenthesized_expression" and c.named_children:
            stack.append(c.named_children[0])
        elif c.type == "binary_expression" and c.child_by_field_name("operator") is not None and \
                c.child_by_field_name("operator").type == ".":
            stack.append(c.child_by_field_name("right"))
            stack.append(c.child_by_field_name("left"))
        else:
            out += _leaf_parts(c)
    return out


def _leaf_parts(n) -> list:
    if n.type in {"encapsed_string", "heredoc", "shell_command_expression"}:
        parts = []
        for c in n.named_children:
            if c.type == "heredoc_body":
                parts += [x for x in c.named_children]
            elif c.type not in {"heredoc_start", "heredoc_end"}:
                parts.append(c)
        return parts
    return [n]


def scope_nodes(scope):
    """Nodes of a scope in document order, not descending into nested functions/classes (arrow fns included)."""
    body = scope.child_by_field_name("body") if scope.type != "program" else scope
    if body is None:
        return
    stack = [body]
    while stack:
        n = stack.pop()
        yield n
        kids = [c for c in n.children if c.type not in FUNCTION_LIKE - {"arrow_function"}
                and c.type not in {"class_declaration", "interface_declaration", "trait_declaration", "enum_declaration"}]
        stack.extend(reversed(kids))


def scopes(root):
    yield root
    for n in iter_nodes(root):
        if n.type in FUNCTION_LIKE - {"arrow_function"}:
            yield n


def _own_host(txt: str) -> bool:
    return bool(re.match(r"""^\$_SERVER\[\s*['"](?:SERVER_NAME|HTTP_HOST)['"]\s*\]$""", txt.strip()))


# Branching constructs: node type -> child types that start an alternative branch. A clean assignment in one
# alternative must not erase taint set by another, so the env is reset at each alternative and joined at the end.
BRANCH_ALTS = {
    "if_statement": {"else_if_clause", "else_clause"},
    "switch_block": {"case_statement", "default_statement"},
    "try_statement": {"catch_clause", "finally_clause"},
}


class TaintAnalyzer:
    """Flow-ordered taint per scope. `env_at(node)` is the tainted-variable set when node is reached."""

    def __init__(self, root, src: bytes, ignore_validators: frozenset = frozenset()):
        self.root, self.src = root, src
        self._ignore_validators = ignore_validators  # validators not to count (a rule that is about the validator itself)
        self._snap: dict[int, frozenset] = {}
        self._scope_of: dict[int, int] = {}
        self._validated_reads = self._validated_subscripts(root)
        # Same-file getters: (kind, lower name) -> origin, for functions / methods that return request data.
        self._getters: dict[tuple[str, str], str] = {}
        fns = [sc for sc in scopes(root) if sc.type in {"function_definition", "method_declaration"}]
        for _ in range(3):  # small fixed point: getter -> getter chains
            for sc in scopes(root):
                self._run(sc)
            found = self._find_getters(fns)
            if found == self._getters:
                break
            self._getters = found

    # ---------------------------------------------------------- sources
    def is_source(self, n) -> str | None:
        src = self.src
        t = n.type
        if t == "variable_name":
            nm = node_text(n, src)[1:]
            if nm in SUPERGLOBALS:
                return f"${nm}"
        if t == "subscript_expression" and n.named_children:
            base = n.named_children[0]
            bn = node_text(base, src)
            if bn[1:] in SUPERGLOBALS:
                txt = node_text(n, src)
                return None if self._read_validated(n, txt) else txt
            if bn == "$_SERVER" and len(n.named_children) > 1:
                key = string_value(n.named_children[1], src)
                if key and SERVER_KEY_RE.match(key):
                    return node_text(n, src)
        if t in CALL_TYPES:
            recv, name = call_name(n, src)
            args = call_args(n)
            if t == "function_call_expression":
                if name == "file_get_contents" and args and (string_value(args[0], src) or "").startswith("php://input"):
                    return "php://input"
                if name == "request" and args:
                    return node_text(n, src)
                if name == "getallheaders":
                    return "getallheaders()"
                return None
            if name in REQUEST_METHODS and REQUEST_RECV_RE.match(recv.replace(" ", "")):
                if name == "getContent" or args or name in {"all", "json", "post", "query", "input"}:
                    return node_text(n, src)
            if t == "scoped_call_expression" and recv in {"Request", "Input"} and name in REQUEST_METHODS:
                return node_text(n, src)
            if name in {"get", "all"} and t == "member_call_expression":
                obj = n.child_by_field_name("object")
                if obj is not None and obj.type == "member_access_expression":
                    bag = node_text(obj.child_by_field_name("name"), src)
                    inner = node_text(obj.child_by_field_name("object"), src).replace(" ", "")
                    if bag in SYMFONY_BAGS and REQUEST_RECV_RE.match(inner):
                        key = (string_value(args[0], src) or "") if args else ""
                        if bag == "attributes" and key.startswith("_") and key not in {"_locale", "_format"}:
                            return None  # `_route`, `_controller`, `_sylius`...: routing config, not the URL
                        return node_text(n, src)
        return None

    # ---------------------------------------------------------- evaluation
    def tainted(self, n, env) -> str | None:
        """Return a description of the taint source if expression n carries request data."""
        if n is None:
            return None
        src = self.src
        s = self.is_source(n)
        if s:
            return s
        t = n.type
        if t == "variable_name":
            nm = node_text(n, src)
            return nm if nm in env else None
        if t in {"parenthesized_expression", "argument", "unary_op_expression"} and n.named_children:
            if t == "unary_op_expression" and not node_text(n, src).startswith("@"):
                return None
            return self.tainted(n.named_children[-1], env)
        if t == "cast_expression":
            return None if CAST_KILL_RE.match(node_text(n, src)) else self.tainted(n.named_children[-1], env)
        if t == "binary_expression":
            op = n.child_by_field_name("operator")
            if op is not None and op.type in {".", "??"}:
                return self.tainted(n.child_by_field_name("left"), env) or self.tainted(n.child_by_field_name("right"), env)
            return None
        if t == "conditional_expression":
            kids = n.named_children
            return next((x for x in (self.tainted(k, env) for k in kids[1:]) if x), None)
        if t in {"encapsed_string", "heredoc", "heredoc_body", "shell_command_expression"}:
            for c in concat_parts(n) if t != "heredoc_body" else n.named_children:
                if c.type not in {"string_content", "escape_sequence", "string", "string_value"}:
                    r = self.tainted(c, env)
                    if r:
                        return r
            return None
        if t in {"subscript_expression", "member_access_expression", "nullsafe_member_access_expression"}:
            if t == "subscript_expression" and n.named_children and                     node_text(n.named_children[0], src)[1:] in SUPERGLOBALS:
                return None  # validated read (is_source returned None): do not fall back to the whole $_GET
            return self.tainted(n.named_children[0], env) if n.named_children else None
        if t in {"dynamic_variable_name", "complex_variable"} or t == "{":
            return None
        if t in CALL_TYPES:
            recv, name = call_name(n, src)
            low = name.lower()
            if low in SANITIZERS or SANITIZER_NAME_RE.match(name):
                return None
            if low in {"str_replace", "str_ireplace"} and call_args(n) and ".." in node_text(call_args(n)[0], src):
                return None
            if t == "function_call_expression" and low in BUILDERS:
                for a in call_args(n):
                    r = self.tainted(a, env)
                    if r:
                        return r
            g = self._getters.get(("fn" if t == "function_call_expression" else "method", low))
            if g and name not in REQUEST_METHODS:
                return g
            return None
        return None

    def leading(self, n, env) -> str | None:
        """Taint only when request data controls the start of the value (scheme/host)."""
        parts = concat_parts(n)
        if not parts:
            return None
        first = parts[0]
        if first.type == "subscript_expression" and _own_host(node_text(first, self.src)):
            return None
        if first.type in {"string_content", "string"}:
            if len(parts) > 1 and parts[1].type == "subscript_expression" and \
                    _own_host(node_text(parts[1], self.src)):
                return None
            lit = node_text(first, self.src).strip("'\"")
            if re.fullmatch(r"(?i)(?:https?:)?//|[a-z]+://", lit) and len(parts) > 1:
                return self.tainted(parts[1], env)
            return None
        if first.type == "variable_name":
            nm = node_text(first, self.src)
            return nm if nm in env and self._leading_vars.get((self._cur_scope, nm)) else None
        return self.tainted(first, env)

    # ---------------------------------------------------------- flow
    def _is_validator(self, call) -> bool:
        _, name = call_name(call, self.src)
        if name in self._ignore_validators:
            return False
        return name in VALIDATORS or bool(VALIDATOR_NAME_RE.match(name))

    @staticmethod
    def _read_key(txt: str) -> str:
        return re.sub(r"\s+", "", txt).replace('"', "'")

    def _scope_id(self, n) -> int:
        sc = enclosing(n, FUNCTION_LIKE - {"arrow_function"})
        return sc.id if sc is not None else self.root.id

    def _validated_subscripts(self, root) -> dict[tuple[int, str], list[tuple[int, int, int]]]:
        """(scope id, normalized read such as $_GET['cb']) -> [(validator end byte, region start, region end)].
        Only regions the validator's result guards (see _guard_regions); a discarded result guards nothing."""
        out: dict[tuple[int, str], list[tuple[int, int, int]]] = {}
        for n in iter_nodes(root):
            if n.type in CALL_TYPES and self._is_validator(n):
                reads = [a for a in call_args(n)[:2] if a.type == "subscript_expression"]
                if not reads:
                    continue
                regions = self._guard_regions(n)
                for a in reads:
                    key = (self._scope_id(n), self._read_key(node_text(a, self.src)))
                    out.setdefault(key, []).extend((n.end_byte, s, e) for s, e in regions)
        return out

    # ---------------------------------------------------------- guards
    def _terminates(self, n) -> bool:
        """The statement / expression always leaves the block: exit, die, return, throw, break, continue."""
        if n is None:
            return False
        t = n.type
        if t in {"exit_statement", "return_statement", "break_statement", "continue_statement", "throw_expression"}:
            return True
        if t == "name":
            return node_text(n, self.src).lower() in {"exit", "die"}
        if t == "function_call_expression":
            return call_name(n, self.src)[1].lower() in {"exit", "die"}
        if t in {"expression_statement", "parenthesized_expression"}:
            return any(self._terminates(c) for c in n.named_children[:1])
        if t in {"compound_statement", "colon_block"}:
            return any(self._terminates(c) for c in n.named_children)
        return False

    @staticmethod
    def _after(stmt) -> list[tuple[int, int]]:
        """From the end of `stmt` to the end of the block that directly holds it (nothing for a brace-less body)."""
        block = stmt.parent
        if block is None or block.type not in BLOCK_TYPES:
            return []
        return [(stmt.end_byte, block.end_byte)]

    def _if_regions(self, stmt, when_true, when_false) -> list[tuple[int, int]]:
        body = stmt.child_by_field_name("body")
        alts = [c for i, c in enumerate(stmt.children) if stmt.field_name_for_child(i) == "alternative"]
        out = []
        if when_true is True and body is not None:
            out.append((body.start_byte, body.end_byte))
        if stmt.type != "if_statement":
            return out  # elseif / while: only the guarded body
        if when_false is True and alts:
            out.append((alts[0].start_byte, stmt.end_byte))  # else / elseif run only when the validator passed
        if when_false is True and self._terminates(body):
            out += self._after(stmt)  # if (!valid(x)) { exit; } ...
        if when_true is True and len(alts) == 1 and alts[0].type == "else_clause" and \
                self._terminates(alts[0].child_by_field_name("body")):
            out += self._after(stmt)  # if (valid(x)) { ... } else { exit; } ...
        return out

    def _guard_regions(self, call) -> list[tuple[int, int]]:
        """Byte ranges where the validator `call` is known to have returned true. Walks up through `!`, `&&` /
        `and`, `||` / `or` and parentheses, tracking what the enclosing expression being true / false implies
        about the validator (True = passed, False = failed, None = unknown):
        - `if (valid(x)) { HERE }`, `elseif (valid(x)) { HERE }`, `while (valid(x)) { HERE }`;
        - `if (!valid(x)) { exit/return/throw/die/break/continue } HERE...` (also `!a(x) || !b(y)`), and the else
          branch of `if (!valid(x))`;
        - `valid(x) && HERE`, `!valid(x) || HERE`, `valid(x) ? HERE : ...`;
        - `valid(x) or die(...); HERE...` / `|| exit` / `or throw` (statement level).
        A discarded or stored result guards nothing (also for `assert*` / `check*` names that may throw: the call
        cannot be told apart from one that only returns a bool)."""
        out: list[tuple[int, int]] = []
        node, when_true, when_false = call, True, False
        while True:
            p = node.parent
            if p is None:
                return out
            t = p.type
            if t == "parenthesized_expression":
                pp = p.parent
                cond = pp.child_by_field_name("condition") if pp is not None else None
                if cond is not None and cond.id == p.id and pp.type in {"if_statement", "else_if_clause",
                                                                         "while_statement"}:
                    return out + self._if_regions(pp, when_true, when_false)
                node = p
                continue
            if t == "unary_op_expression" and node_text(p, self.src).lstrip().startswith("!"):
                when_true, when_false = when_false, when_true
                node = p
                continue
            if t == "binary_expression":
                op = p.child_by_field_name("operator")
                op = op.type.lower() if op is not None else ""
                left, right = p.child_by_field_name("left"), p.child_by_field_name("right")
                is_left = left is not None and left.id == node.id
                if op in {"&&", "and"}:
                    if is_left and when_true is True and right is not None:
                        out.append((right.start_byte, right.end_byte))
                    when_false = None
                elif op in {"||", "or"}:
                    if is_left and when_false is True and right is not None:
                        out.append((right.start_byte, right.end_byte))
                    if is_left and when_true is True and self._terminates(right) and p.parent is not None and \
                            p.parent.type == "expression_statement":
                        out += self._after(p.parent)
                    when_true = None
                else:
                    return out
                node = p
                continue
            if t == "conditional_expression":
                kids = p.named_children
                if kids and kids[0].id == node.id:
                    body, alt = p.child_by_field_name("body"), p.child_by_field_name("alternative")
                    if when_true is True and body is not None:
                        out.append((body.start_byte, body.end_byte))
                    if when_false is True and alt is not None:
                        out.append((alt.start_byte, alt.end_byte))
                return out
            return out

    def _read_validated(self, n, txt: str) -> bool:
        """True when this superglobal read follows a validator call on the same read, in the same scope, inside a
        region the validator's result guards."""
        hits = self._validated_reads.get((self._scope_id(n), self._read_key(txt)))
        return bool(hits) and any(end <= n.start_byte and bs <= n.start_byte < be for end, bs, be in hits)

    def _validated(self, sc) -> set[str]:
        out = set()
        for n in scope_nodes(sc):
            if n.type in CALL_TYPES:
                if self._is_validator(n):
                    for a in call_args(n)[:3]:
                        if a.type == "variable_name":
                            out.add(node_text(a, self.src))
            elif n.type == "binary_expression":
                op = n.child_by_field_name("operator")
                if op is not None and op.type in {"===", "=="}:
                    l, r = n.child_by_field_name("left"), n.child_by_field_name("right")
                    for a, b in ((l, r), (r, l)):
                        if a is not None and a.type == "variable_name" and b is not None and \
                                b.type in {"string", "integer"} and node_text(b, self.src) not in {"''", '""', "0"}:
                            out.add(node_text(a, self.src))
            elif n.type == "match_expression" or n.type == "switch_statement":
                cond = n.child_by_field_name("condition")
                if cond is not None:
                    for c in iter_nodes(cond):
                        if c.type == "variable_name":
                            out.add(node_text(c, self.src))
        return out

    def _find_getters(self, fns) -> dict[tuple[str, str], str]:
        out: dict[tuple[str, str], str] = {}
        for sc in fns:
            nm = sc.child_by_field_name("name")
            if nm is None:
                continue
            name = node_text(nm, self.src)
            if name in REQUEST_METHODS or name.lower() in SANITIZERS or SANITIZER_NAME_RE.match(name):
                continue
            for n in scope_nodes(sc):
                if n.type == "return_statement" and n.named_children and n.id in self._snap:
                    self._cur_scope = self._scope_of.get(n.id, sc.id)
                    r = self.tainted(n.named_children[0], self._snap[n.id])
                    if r:
                        kind = "fn" if sc.type == "function_definition" else "method"
                        out.setdefault((kind, name.lower()), f"{r} -> returned by {name}()")
                        break
        return out

    def _run(self, sc):
        src = self.src
        validated = self._validated(sc)
        env: set[str] = set()
        if not hasattr(self, "_leading_vars"):
            self._leading_vars = {}
        self._cur_scope = sc.id
        sid = sc.id
        for _ in range(2):  # second pass approximates loops
            ctxs: list[dict] = []  # open if / switch / try: env before it, union of finished branch ends
            for n in scope_nodes(sc):
                while ctxs and n.start_byte >= ctxs[-1]["end"]:
                    c = ctxs.pop()
                    if c["alt"]:
                        env |= c["acc"]
                        if not c["closed"]:
                            env |= c["pre"]
                if ctxs and n.parent is not None and n.parent.id == ctxs[-1]["id"] and                         n.type in BRANCH_ALTS[ctxs[-1]["kind"]]:
                    c = ctxs[-1]
                    c["acc"] |= env
                    c["alt"] = True
                    if c["kind"] != "try_statement":
                        env.clear()
                        env |= c["pre"]
                    if n.type in {"else_clause", "default_statement"}:
                        c["closed"] = True
                self._snap[n.id] = frozenset(env)
                if n.type in BRANCH_ALTS:
                    ctxs.append({"id": n.id, "kind": n.type, "end": n.end_byte, "pre": set(env),
                                 "acc": set(), "alt": False, "closed": False})
                self._scope_of[n.id] = sid
                if n.type in {"assignment_expression", "augmented_assignment_expression"}:
                    left = n.child_by_field_name("left")
                    right = n.child_by_field_name("right")
                    nm = var_name(left, src)
                    if nm is None and left is not None and left.type == "subscript_expression" and left.named_children:
                        nm = var_name(left.named_children[0], src)  # $arr['k'] = taint taints $arr
                        if nm and self.tainted(right, env) and nm not in validated:
                            env.add(nm)
                        continue
                    if nm is None or nm == "$this":
                        continue
                    r = self.tainted(right, env)
                    if n.type == "augmented_assignment_expression":
                        aop = n.child_by_field_name("operator")
                        if aop is not None and aop.type in {"+=", "-=", "*=", "/=", "%=", "**="}:
                            env.discard(nm)  # arithmetic always yields a number
                            continue
                        if r and nm not in validated:
                            env.add(nm)
                        continue
                    if r and nm not in validated:
                        env.add(nm)
                        self._leading_vars[(sid, nm)] = bool(self.leading(right, env))
                    else:
                        env.discard(nm)
                elif n.type == "foreach_statement":
                    kids = n.named_children
                    if kids and self.tainted(kids[0], env):
                        for c in kids[1:]:
                            if c.type == "compound_statement" or c.type.endswith("statement"):
                                break
                            for v in iter_nodes(c):
                                if v.type == "variable_name" and node_text(v, src) not in validated:
                                    env.add(node_text(v, src))
            while ctxs:
                c = ctxs.pop()
                if c["alt"]:
                    env |= c["acc"]
                    if not c["closed"]:
                        env |= c["pre"]
        # call-site parameter seeding is not done: helpers only see their own sources

    def env_at(self, node) -> frozenset:
        n = node
        while n is not None:
            if n.id in self._snap:
                self._cur_scope = self._scope_of[n.id]
                return self._snap[n.id]
            n = n.parent
        return frozenset()

    def taint_of(self, node) -> str | None:
        return self.tainted(node, self.env_at(node))

    def leading_of(self, node) -> str | None:
        return self.leading(node, self.env_at(node))
