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
import os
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
              "serialize", "var_export", "print_r", "gettype", "get_class", "spl_object_hash", "array_keys",
              "ldap_escape"}
# Escapers work for one sink class only. name -> the sink kinds the escaped value is safe for.
# kinds: xss, sql (value already quoted / numeric-safe), sqlq (safe only inside a quoted string literal), cmd, path,
# regex, ldap (filter), ldapdn.
_HTML = frozenset({"xss"})
KIND_SANITIZERS = {
    **{n: _HTML for n in ("htmlspecialchars", "htmlentities", "e", "esc_html", "esc_attr", "esc_js", "esc_url",
                          "esc_url_raw", "esc_textarea", "esc_html__", "esc_attr__", "esc_xml", "wp_kses",
                          "wp_kses_post", "wp_kses_data", "sanitize_text_field", "sanitize_textarea_field",
                          "strip_tags", "json_encode", "serialize", "var_export", "print_r", "urlencode",
                          "rawurlencode", "http_build_query")},
    "escapeshellarg": frozenset({"cmd"}), "escapeshellcmd": frozenset({"cmd"}),
    "basename": frozenset({"path"}), "sanitize_file_name": frozenset({"path"}),
    **{n: frozenset({"sqlq"}) for n in ("esc_sql", "mysqli_real_escape_string", "mysqli_escape_string", "real_escape_string",
                                        "mysql_real_escape_string", "pg_escape_string", "sqlite_escape_string",
                                        "addslashes", "escape", "escapestring")},
    **{n: frozenset({"sql"}) for n in ("pg_escape_literal", "pg_escape_identifier", "quote", "quoteidentifier",
                                       "quotename")},
    "preg_quote": frozenset({"regex"}),
}
KIND_SANITIZERS = {k.lower(): v for k, v in KIND_SANITIZERS.items()}
GENERAL_SANITIZERS = frozenset(n for n in SANITIZERS if n.lower() not in KIND_SANITIZERS and
                               n not in {"filter_var", "ldap_escape"})
# words in an unknown sanitizer's name that say which class it protects
NAME_KINDS = (("html", "xss"), ("xss", "xss"), ("attr", "xss"), ("shell", "cmd"), ("cmd", "cmd"), ("command", "cmd"),
              ("sql", "sql"), ("path", "path"), ("filename", "path"), ("regex", "regex"), ("ldap", "ldap"))
SANITIZER_NAME_RE = re.compile(r"(?i)^(?:sanitiz|validat|escape|esc_|encode|clean|safe|whitelist|allowlist|quote)")
VALIDATOR_NAME_RE = re.compile(r"(?i)^(?:wp_)?(?:check|valid|verify|is_valid|is_allowed|is_safe|assert_valid)")
VALIDATORS = {"in_array", "is_numeric", "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "preg_match",
              "filter_var", "array_key_exists", "is_int", "is_integer", "checkdate", "array_search", "settype"}
CAST_KILL_RE = re.compile(r"(?i)^\(\s*(?:int|integer|float|double|bool|boolean)\s*\)")


# Speed: a flow analyzer (own fixpoint over the file) is built only when the file has a node it could report on.
# The gates are AST conditions taken from the analyzers' own sink / source rules, so they are exact. Setting
# FLOW_EAGER (env VETGATE_PHP_EAGER_FLOWS=1) builds every analyzer up front; tests assert the findings are identical.
FLOW_EAGER = bool(os.environ.get("VETGATE_PHP_EAGER_FLOWS"))


class LazyFlow:
    """Proxy that builds the analyzer on first use."""

    def __init__(self, factory):
        self._factory = factory
        self._obj = None

    def __getattr__(self, name):
        if self._obj is None:
            self._obj = self._factory()
        return getattr(self._obj, name)


def lazy_flow(factory):
    return factory() if FLOW_EAGER else LazyFlow(factory)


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


def __getattr__(name):
    """`from .common import TaintAnalyzer`: the engine lives in taint.py (loaded lazily to avoid an import cycle)."""
    if name == "TaintAnalyzer":
        from .taint import TaintAnalyzer
        return TaintAnalyzer
    raise AttributeError(name)
