"""PHP security rules (baseline set). Taint comes from common.TaintAnalyzer (single file, per function)."""
import re

from ...core import make_finding, short
from ..nodejs.security import (CONN_URI_RE, CSS_SELECTOR_RE, NOT_SENSITIVE_RE, PLACEHOLDER_RE, PROVIDER_PATTERNS,
                               RANDOM_BENIGN_RE, RANDOM_SECURITY_RE, SECRET_KEY_RE, SECRET_SUFFIX_RE, SENSITIVE_NAME_RE,
                               SQL_KEYWORD_RE, _looks_secret)
from .common import (CALL_TYPES, CAST_KILL_RE, FUNCTION_LIKE, TaintAnalyzer, call_args, call_name, concat_parts,
                     enclosing, iter_nodes, line_of, node_text, scope_nodes, string_value, var_name)

MODULE = "php-security"

DB_RECV_RE = re.compile(r"(?i)db|pdo|conn|mysql|sql|wpdb|database|link|dbh|stmt|connection|^DB$")
SQL_FUNCS = {"mysqli_query": -1, "mysql_query": 0, "mysqli_multi_query": -1, "mysqli_real_query": -1,
             "pg_query": -1, "pg_send_query": -1, "sqlite_query": -1, "mssql_query": 0, "odbc_exec": -1,
             "db2_exec": -1, "oci_parse": -1, "mysqli_prepare": -1}
SQL_METHODS = {"query", "exec", "prepare", "multi_query", "real_query", "get_results", "get_var", "get_row",
               "get_col", "unprepared", "statement", "select", "insert", "update", "delete", "raw", "whereRaw",
               "selectRaw", "orderByRaw", "havingRaw", "groupByRaw", "fromRaw", "executeQuery", "executeStatement",
               "fetchAll", "fetchAssociative", "fetchOne", "fetchAllAssociative", "createQuery", "createNativeQuery"}
LARAVEL_RAW = {"raw", "whereRaw", "selectRaw", "orderByRaw", "havingRaw", "groupByRaw", "fromRaw", "unprepared",
               "statement", "select", "insert", "update", "delete"}
CMD_FUNCS = {"exec", "system", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec"}
FILE_FUNCS = {"file_get_contents", "fopen", "readfile", "unlink", "file", "file_put_contents", "copy", "rename",
              "opendir", "scandir", "rmdir", "mkdir", "parse_ini_file", "highlight_file", "show_source",
              "fpassthru", "move_uploaded_file", "touch", "glob", "simplexml_load_file", "gzopen", "readgzfile"}
STORAGE_METHODS = {"download", "get", "delete", "put", "readStream", "file"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "send", "requestAsync", "getAsync",
                "postAsync"}
HTTP_RECV_RE = re.compile(r"(?i)client|guzzle|http")
OUTPUT_SAFE = {"htmlspecialchars", "htmlentities", "e", "esc_html", "esc_attr", "esc_url", "json_encode",
               "intval", "wp_kses", "wp_kses_post", "strip_tags", "number_format"}
LOG_FUNCS = {"error_log", "syslog", "logger", "info", "debug", "warning", "error", "notice", "critical", "alert",
             "emergency", "log"}
LOG_RECV_RE = re.compile(r"(?i)^(?:Log|\\?Illuminate\\Support\\Facades\\Log|\$(?:this->)?(?:logger|log)|logger\(\)|"
                         r"\$(?:this->)?container->get\(['\"]logger['\"]\))$")
WEAK_HASH = {"md5", "sha1"}
PASSWORD_RE = re.compile(r"(?i)passw|\bpwd\b|\$pwd|pass\b|\$pass\b")
RANDOM_FUNCS = {"rand", "mt_rand", "uniqid", "lcg_value", "str_shuffle", "array_rand", "shuffle"}
TRACE_METHODS = {"getTraceAsString", "getTrace"}
CONFIG_GUARD_RE = re.compile(r"(?i)verify|insecure|ssl|tls|cert|option|config|setting")
I18N_PATH_RE = re.compile(r"(?i)/(?:lang|langs|languages|locales?|translations?|i18n)/")
DEV_GUARD_RE = re.compile(r"(?i)APP_DEBUG|app\.debug|WP_DEBUG|isDebug|debug\s*\)|environment\(|isLocal|ENV")


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


class Ctx:
    def __init__(self, root, src: bytes, i18n: bool = False):
        self.root, self.src, self.i18n = root, src, i18n
        self.t = TaintAnalyzer(root, src)
        self.code = src.decode("utf-8", errors="ignore")

    def text(self, n) -> str:
        return node_text(n, self.src)


def _is_sqlish(ctx, arg) -> bool:
    for p in concat_parts(arg):
        if p.type in {"string_content", "string"} and SQL_KEYWORD_RE.search(ctx.text(p) + " "):
            return True
    return False


def _sql(ctx, n, recv, name, args, out):
    target = None
    if n.type == "function_call_expression" and name in SQL_FUNCS and args:
        target = args[SQL_FUNCS[name]] if SQL_FUNCS[name] < len(args) else args[-1]
    elif n.type != "function_call_expression" and name in SQL_METHODS and args:
        static_db = n.type == "scoped_call_expression" and recv == "DB"
        if name in LARAVEL_RAW and not (static_db or name.endswith("Raw") or name == "raw"):
            if not (DB_RECV_RE.search(recv) and _is_sqlish(ctx, args[0])):
                return
        elif not (static_db or name.endswith("Raw") or DB_RECV_RE.search(recv) or _is_sqlish(ctx, args[0])):
            return
        target = args[0]
    if target is None or target.type in {"string"}:
        return
    src = ctx.t.taint_of(target)
    if src:
        out.append(_f("SQL_INJ", n, "high", source=src, guard="no prepared statement / bound parameter",
                      sink=f"{recv + '->' if recv else ''}{name}()",
                      reason="Request data concatenated or interpolated into SQL text lets an attacker change the "
                             "query. Use prepared statements with bound parameters (PDO ?/:name, $wpdb->prepare, "
                             "query builder bindings)."))


def _cmd(ctx, n, name, args, out):
    if n.type == "function_call_expression" and name in CMD_FUNCS and args:
        src = ctx.t.taint_of(args[0])
        if src:
            out.append(_f("CMD_INJ", n, "high", source=src, guard="no escapeshellarg()", sink=f"{name}()",
                          reason="Request data in a shell command allows command injection. Avoid the shell "
                                 "(proc_open with an argument array) or wrap each argument in escapeshellarg()."))


def _code(ctx, n, name, args, out):
    if n.type != "function_call_expression" or not args:
        return
    if name in {"eval", "assert", "create_function"}:
        src = next((s for s in (ctx.t.taint_of(a) for a in args) if s), None)
        if src or name == "create_function":
            out.append(_f("CODE_INJECTION", n, "high" if src else "medium", source=src or "create_function()",
                          guard="code built from a string at runtime", sink=f"{name}()",
                          reason="Evaluating strings as PHP code runs whatever the input contains. Use a lookup "
                                 "table or closures instead."))
    elif name in {"preg_replace", "preg_filter"}:
        pat = string_value(args[0], ctx.src)
        closing = {"(": ")", "[": "]", "{": "}", "<": ">"}
        end = pat.rfind(closing.get(pat[0], pat[0])) if pat and not pat[0].isalnum() else 0
        flags = pat[end + 1:] if end > 0 else ""
        if re.fullmatch(r"[a-zA-Z]*", flags) and "e" in flags:
            out.append(_f("CODE_INJECTION", n, "medium", source=f"pattern {short(pat, 40)}",
                          guard="/e modifier evaluates the replacement as PHP", sink=f"{name}()",
                          reason="The /e modifier evals the replacement; use preg_replace_callback()."))


def _path(ctx, n, recv, name, args, out):
    target = None
    if n.type == "function_call_expression" and name in FILE_FUNCS and args:
        target = args[-1] if name == "move_uploaded_file" else args[0]
        if name == "file_get_contents" and (string_value(args[0], ctx.src) or "").startswith("php://"):
            return
    elif n.type == "scoped_call_expression" and recv == "Storage" and name in STORAGE_METHODS and args:
        target = args[0]
    elif n.type == "member_call_expression" and name == "download" and recv.replace(" ", "") == "response()" and args:
        target = args[0]
    if target is None:
        return
    lead = concat_parts(target)
    if lead and lead[0].type in {"string_content", "string"} and \
            re.match(r"(?i)['\"]?https?://", ctx.text(lead[0])):
        return  # URL: SSRF rule
    src = ctx.t.taint_of(target)
    if src:
        out.append(_f("PATH_TRAVERSAL", n, "high", source=src, guard="no basename() / realpath() prefix check",
                      sink=f"{name}()",
                      reason="Request data in a file path lets ../ sequences reach files outside the intended "
                             "folder. Use basename() or resolve with realpath() and check the base directory."))


def _include(ctx, n, out):
    kids = n.named_children
    if not kids:
        return
    src = ctx.t.taint_of(kids[0])
    if src:
        kw = ctx.text(n).split("(")[0].split()[0]
        out.append(_f("PATH_TRAVERSAL", n, "high", source=src, guard="included path built from request data",
                      sink=kw, reason="Including a request-controlled path is local/remote file inclusion and runs "
                                      "arbitrary PHP. Map the input to a fixed list of files."))


def _ssrf(ctx, n, recv, name, args, out):
    target = None
    if n.type == "function_call_expression":
        if name == "curl_init" and args:
            target = args[0]
        elif name == "curl_setopt" and len(args) >= 3 and ctx.text(args[1]) == "CURLOPT_URL":
            target = args[2]
        elif name in {"file_get_contents", "fopen", "get_headers", "simplexml_load_file"} and args:
            lead = concat_parts(args[0])
            if lead and lead[0].type in {"string_content", "string"} and re.match(r"(?i)['\"]?https?://", ctx.text(lead[0])):
                target = args[0]
    elif name in HTTP_METHODS and args and (HTTP_RECV_RE.search(recv) or recv == "Http"):
        target = args[1] if name in {"request", "requestAsync"} and len(args) > 1 else args[0]
    if target is None:
        return
    src = ctx.t.leading_of(target)
    if src:
        out.append(_f("SSRF", n, "high", source=src, guard="request data controls the URL scheme/host",
                      sink=f"{name}()",
                      reason="The server fetches a URL the caller chooses: internal services and cloud metadata "
                             "(169.254.169.254) become reachable. Allow-list hosts."))


def _redirect(ctx, n, recv, name, args, out):
    target = None
    if n.type == "function_call_expression" and name == "header" and args:
        parts = concat_parts(args[0])
        if parts and parts[0].type in {"string_content", "string"} and \
                re.fullmatch(r"(?i)['\"]?\s*location:\s*['\"]?", ctx.text(parts[0])) and len(parts) > 1:
            src = ctx.t.leading_of(parts[1])
            if src:
                out.append(_redir_f(n, src, "header('Location: ...')"))
        return
    if n.type == "function_call_expression" and name in {"redirect", "wp_redirect"} and args:
        target = args[0]
    elif name in {"to", "away"} and (recv.replace(" ", "") == "redirect()" or recv == "Redirect") and args:
        target = args[0]
    elif n.type == "object_creation_expression":
        target = args[0] if args else None
    if target is not None:
        src = ctx.t.leading_of(target)
        if src:
            out.append(_redir_f(n, src, f"{name}()"))


def _redir_f(n, src, sink):
    return _f("OPEN_REDIRECT", n, "medium", source=src, guard="redirect target not checked against an allow-list",
              sink=sink, reason="An attacker-controlled redirect sends users to a phishing site under your domain. "
                                "Redirect only to relative paths or allow-listed hosts.")


def _xss_expr(ctx, n, sink, out):
    src = ctx.t.taint_of(n)
    if src:
        out.append(_f("XSS_RAW_HTML", n, "high", source=src, guard="no htmlspecialchars()/e()", sink=sink,
                      reason="Request data echoed into HTML runs attacker script in the victim's browser. Escape "
                             "with htmlspecialchars($v, ENT_QUOTES) or a template engine that auto-escapes."))


NUMERIC_FUNCS = {"intval", "floatval", "doubleval", "boolval", "is_numeric", "is_int", "is_float", "ctype_digit"}
ARITH_OPS = {"+", "-", "*", "/", "%", "**"}
ARITH_ASSIGN_OPS = {"+=", "-=", "*=", "/=", "%=", "**="}
NUMERIC_SETTYPE = {"int", "integer", "float", "double", "bool", "boolean"}


def _numeric_cast(node, src) -> bool:
    return node.type == "cast_expression" and bool(CAST_KILL_RE.match(node_text(node, src)))


def _numeric_only(ctx, call) -> bool:
    """The unserialize() result is reduced to int / float / bool before anything reads it: `(int) unserialize(..)`,
    `$v = unserialize(..); $v = (int) $v;`, intval / floatval / settype($v, 'int'). Such a value cannot carry an
    injection payload into any sink (SQL, HTML, shell...), unlike one that was merely escaped for a single context.
    The object-injection risk of unserialize() itself remains, which is why the rule stays on at low."""
    src = ctx.src
    p = call.parent
    if p is not None and _numeric_cast(p, src):
        return True
    if p is None or p.type != "assignment_expression" or p.child_by_field_name("right") is None or             p.child_by_field_name("right").id != call.id:
        return False
    var = var_name(p.child_by_field_name("left"), src)
    stmt = p.parent
    sc = enclosing(call, FUNCTION_LIKE - {"arrow_function"})
    if var is None or stmt is None or stmt.type != "expression_statement":
        return False
    seen = False
    for v in scope_nodes(sc if sc is not None else ctx.root):
        if v.type != "variable_name" or v.start_byte < stmt.end_byte or node_text(v, src) != var:
            continue
        verdict = _numeric_read(v, var, src)
        if verdict is None:
            return False
        seen = True
        if verdict == "stop":
            return True
    return seen


def _numeric_read(v, var, src) -> str | None:
    """'stop' (the variable now holds a number / is overwritten), 'ok' (read as a number only), None (any other use)."""
    p = v.parent
    if p is not None and p.type == "parenthesized_expression":
        p = p.parent
    if p is None:
        return None
    if _numeric_cast(p, src):
        a = p.parent
        return "stop" if a is not None and a.type == "assignment_expression" and             var_name(a.child_by_field_name("left"), src) == var else "ok"
    if p.type == "augmented_assignment_expression" and p.child_by_field_name("left") is not None and             p.child_by_field_name("left").id == v.id:
        op = p.child_by_field_name("operator")
        return "stop" if op is not None and op.type in ARITH_ASSIGN_OPS else None  # `$v += 0` coerces to a number
    if p.type == "binary_expression":  # `$v + 0`, `$v * 1`: arithmetic always yields a number
        op = p.child_by_field_name("operator")
        if op is not None and op.type in ARITH_OPS:
            a = p.parent
            return "stop" if a is not None and a.type == "assignment_expression" and                 var_name(a.child_by_field_name("left"), src) == var else "ok"
        return None
    if p.type == "argument":
        call = p.parent.parent if p.parent is not None else None
        if call is not None and call.type == "function_call_expression":
            name = call_name(call, src)[1].lower()
            args = call_args(call)
            if name in NUMERIC_FUNCS:
                a = call.parent
                return "stop" if a is not None and a.type == "assignment_expression" and                     var_name(a.child_by_field_name("left"), src) == var else "ok"
            if name == "settype" and len(args) > 1 and args[0].id == v.id and                     (string_value(args[1], src) or "").lower() in NUMERIC_SETTYPE:
                return "stop"
        return None
    if p.type == "assignment_expression" and p.child_by_field_name("left") is not None and             p.child_by_field_name("left").id == v.id:
        right = p.child_by_field_name("right")
        return "ok" if right is not None and var in node_text(right, src) else None  # overwritten: not provably numeric
    return None


def _deser(ctx, n, name, args, out):
    if n.type == "function_call_expression" and name == "unserialize" and args:
        if len(args) > 1 and re.search(r"allowed_classes['\"]\s*=>\s*(?:false|\[)", ctx.text(args[1])):
            return
        src = ctx.t.taint_of(args[0])
        if src:
            numeric = _numeric_only(ctx, n)
            out.append(_f("INSECURE_DESERIALIZATION", n, "low" if numeric else "high", source=src,
                          guard=("result is cast to a number before any use (objects are still instantiated)"
                                 if numeric else "no ['allowed_classes' => false]"), sink="unserialize()",
                          reason="unserialize() of request data instantiates arbitrary classes (POP gadget chains "
                                 "reach code execution). Use json_decode() or pass ['allowed_classes' => false]."))


def _cert(ctx, n, name, args, out):
    if name == "curl_setopt" and len(args) >= 3:
        opt, val = ctx.text(args[1]), ctx.text(args[2]).lower()
        if opt in {"CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST"} and val in {"false", "0"}:
            if not _conditional_opt_out(ctx, n):
                out.append(_cert_f(n, f"{opt} = {val}"))


def _conditional_opt_out(ctx, n) -> bool:
    """Inside `if ($options['verify'] === false)` / a debug or env check: a caller-chosen switch, not a hardcode."""
    p = n.parent
    while p is not None and p.type not in FUNCTION_LIKE:
        if p.type in {"if_statement", "else_if_clause", "conditional_expression"}:
            cond = p.child_by_field_name("condition") or (p.named_children[0] if p.named_children else None)
            if cond is not None and (CONFIG_GUARD_RE.search(ctx.text(cond)) or DEV_GUARD_RE.search(ctx.text(cond))):
                return True
        p = p.parent
    return False


def _cert_f(n, what):
    return _f("CERT_VALIDATION_DISABLED", n, "high", source=what, guard="TLS certificate validation turned off",
              sink="HTTPS connection", reason="Without certificate checks any network attacker can read and alter "
                                              "the traffic (MITM). Fix the CA bundle instead.")


def _array_pairs(ctx, n, out):
    key = n.named_children[0] if len(n.named_children) == 2 else None
    if key is None:
        return
    k, v = ctx.text(key).strip("'\""), n.named_children[1]
    vt = ctx.text(v).lower()
    if k in {"CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST", "verify_peer", "verify_peer_name", "verify"} \
            and vt in {"false", "0"} and key.type in {"name", "string", "qualified_name"}:
        if k == "verify" and not re.search(r"(?i)guzzle|client|http", ctx.code):
            return
        out.append(_cert_f(n, f"{k} => {vt}"))
        return
    _secret(ctx, n, k, v, out)


def _secret(ctx, n, name, value, out):
    val = string_value(value, ctx.src)
    if val is None:
        return
    for label, rx in PROVIDER_PATTERNS:
        if rx.search(val):
            out.append(_secret_f(n, label))
            return
    m = CONN_URI_RE.search(val)
    if m and not PLACEHOLDER_RE.match(m.group("pw")):
        out.append(_secret_f(n, "connection string with password"))
        return
    if ctx.i18n or not val.isascii() or re.fullmatch(r"[A-Z][A-Z0-9_]+", val) or \
            not re.search(r"[A-Za-z0-9]{6,}", val) or CSS_SELECTOR_RE.fullmatch(val):
        return  # translation string, constant name, masked placeholder or a page-object CSS selector
    bare = name.lstrip("$").split("->")[-1]
    exact = SECRET_KEY_RE.match(bare)
    if (exact or (SECRET_SUFFIX_RE.match(bare) and _looks_secret(val))) and len(val) >= 8 and " " not in val and \
            not PLACEHOLDER_RE.match(val) and not re.match(r"(?i)^(?:env|getenv|\$|%|\{)", val):
        out.append(_secret_f(n, f"{bare} literal"))


def _secret_f(n, what):
    return _f("HARDCODED_SECRET", n, "high", source=what, guard="secret committed in source",
              sink="source control", reason="Secrets in code leak through the repo and builds. Load them from env "
                                            "(getenv / env()) or a secret store and rotate this one.")


def _weak(ctx, n, name, args, out):
    if name in WEAK_HASH and args:
        arg = ctx.text(args[0])
        assign = enclosing(n, {"assignment_expression"})
        tgt = ctx.text(assign.child_by_field_name("left")) if assign is not None else ""
        verifying = enclosing(n, {"for_statement", "while_statement", "do_statement", "binary_expression"}) is not None \
            or (n.parent is not None and n.parent.type == "argument" and n.parent.parent.parent is not None and
                call_name(n.parent.parent.parent, ctx.src)[1] == "hash_equals")
        if (PASSWORD_RE.search(arg) or PASSWORD_RE.search(tgt)) and not verifying:
            out.append(_f("WEAK_CRYPTO", n, "medium", source=f"{name}({short(arg, 40)})",
                          guard="fast unsalted hash for a password", sink="password storage",
                          reason="md5/sha1 password hashes are cracked in seconds. Use password_hash() / "
                                 "password_verify()."))


def _random(ctx, n, name, out):
    if name not in RANDOM_FUNCS:
        return
    ctxt = ""
    assign = enclosing(n, {"assignment_expression"})
    if assign is not None:
        ctxt = ctx.text(assign.child_by_field_name("left"))
    shuffled_material = False
    if name == "shuffle":
        # shuffle() reorders its argument in place: judge by what is shuffled. Shuffling display candidates inside
        # scan_token() makes no secret; shuffling a character pool inside reset_link() builds one.
        args = call_args(n)
        ctxt = ctx.text(args[0]) if args else ""
        shuffled_material = bool(re.search(r"(?i)char|alphabet|pool|letter|digit|symbol|alnum", ctxt))
    elif name == "array_rand":
        # array_rand() returns an existing array key: `$randomKey = array_rand($rows)` is an index, not a key.
        ctxt = re.sub(r"(?i)key$", "", ctxt.strip())
    fn = enclosing(n, FUNCTION_LIKE)
    if (shuffled_material or (not ctxt and name != "shuffle")) and fn is not None and \
            fn.child_by_field_name("name") is not None:
        ctxt += " " + ctx.text(fn.child_by_field_name("name"))
    if RANDOM_SECURITY_RE.search(ctxt) and not RANDOM_BENIGN_RE.search(ctxt):
        out.append(_f("INSECURE_RANDOM", n, "medium", source=f"{name}() for {short(ctxt.strip(), 40)}",
                      guard="non-cryptographic PRNG", sink="security token",
                      reason="rand/mt_rand/uniqid are predictable; use random_bytes() / random_int() for tokens."))


def _log(ctx, n, recv, name, args, out):
    is_log = (n.type == "function_call_expression" and name in {"error_log", "syslog"}) or \
             (name in LOG_FUNCS and LOG_RECV_RE.match(recv.replace(" ", "")))
    if not is_log:
        return
    for a in args:
        for v in iter_nodes(a):
            if v.type == "variable_name" or v.type == "member_access_expression":
                nm = ctx.text(v.child_by_field_name("name") if v.type == "member_access_expression" else v).lstrip("$")
                if SENSITIVE_NAME_RE.match(nm) and not NOT_SENSITIVE_RE.search(nm):
                    out.append(_f("LOG_SENSITIVE_DATA", n, "medium", source=ctx.text(v),
                                  guard="secret value written to the log", sink=f"{name}()",
                                  reason="Logs are widely readable and retained; never log passwords or tokens."))
                    return


def _trace(ctx, n, name, out):
    if name not in TRACE_METHODS:
        return
    p = n.parent
    while p is not None and p.type not in FUNCTION_LIKE and p.type not in {"expression_statement", "return_statement"}:
        if p.type in {"echo_statement", "print_intrinsic", "exit_statement"}:
            break
        p = p.parent
    stmt = p
    is_resp = stmt is not None and stmt.type in {"echo_statement", "print_intrinsic", "exit_statement"}
    if not is_resp and stmt is not None and re.search(r"\bresponse\(\)|->json\(|new\s+JsonResponse|new\s+Response",
                                                       ctx.text(stmt)):
        is_resp = True
    if not is_resp and stmt is not None and stmt.type == "expression_statement" and \
            re.match(r"\s*(?:print_r|var_dump|var_export)\s*\(", ctx.text(stmt)) and \
            not re.search(r"\btrue\s*\)\s*;?\s*$", ctx.text(stmt)):
        is_resp = True  # dumped straight to the output
    if not is_resp and stmt is not None and stmt.type == "return_statement":
        fn = enclosing(n, FUNCTION_LIKE)
        owner = enclosing(n, {"class_declaration"})
        head = ctx.text(fn)[:120] if fn is not None else ""
        if re.search(r"(?i)\b(?:render|respond|toResponse|handle|report)\w*\s*\(", head) and \
                (owner is None or re.search(r"(?i)handler|exception|error", ctx.text(owner)[:150])):
            is_resp = True  # exception handler returning the trace to the framework renderer
    fn_all = enclosing(n, FUNCTION_LIKE)
    if is_resp and fn_all is not None and re.search(r"(?i)errors?[./]debug|debug\w*(?:page|view|render)", ctx.text(fn_all)):
        is_resp = False  # a debug page (`view('errors.debug')`) is shown only when debugging is on
    if is_resp and not DEV_GUARD_RE.search(ctx.text(enclosing(n, {"if_statement"}) or n)):
        out.append(_f("EXCEPTION_DETAILS_IN_RESPONSE", n, "medium", source=f"$e->{name}()",
                      guard="stack trace sent to the client", sink="HTTP response",
                      reason="Stack traces reveal paths, libraries and queries. Log them and return a generic error."))


def analyze(root, src: bytes, path=None) -> list[dict]:
    ctx = Ctx(root, src, i18n=bool(path is not None and I18N_PATH_RE.search(path.as_posix())))
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if t in CALL_TYPES:
            recv, name = call_name(n, src)
            args = call_args(n)
            _sql(ctx, n, recv, name, args, out)
            _cmd(ctx, n, name, args, out)
            _code(ctx, n, name, args, out)
            _path(ctx, n, recv, name, args, out)
            _ssrf(ctx, n, recv, name, args, out)
            _redirect(ctx, n, recv, name, args, out)
            _deser(ctx, n, name, args, out)
            _cert(ctx, n, name, args, out)
            _weak(ctx, n, name, args, out)
            _random(ctx, n, name, out)
            _log(ctx, n, recv, name, args, out)
            _trace(ctx, n, name, out)
            if name == "libxml_disable_entity_loader" and args and ctx.text(args[0]).lower() == "false":
                out.append(_xxe(n, "libxml_disable_entity_loader(false)"))
            elif t == "function_call_expression" and name == "define" and len(args) == 2:
                _secret(ctx, n, (string_value(args[0], src) or ""), args[1], out)
            if name in {"printf", "vprintf"} and args:
                for a in args[1:]:
                    _xss_expr(ctx, a, f"{name}()", out)
        elif t == "name" and ctx.text(n) == "LIBXML_NOENT" and enclosing(n, {"arguments"}) is not None:
            out.append(_xxe(n, "LIBXML_NOENT"))
        elif t == "include_expression" or t in {"include_once_expression", "require_expression",
                                               "require_once_expression"}:
            _include(ctx, n, out)
        elif t == "shell_command_expression":
            s = ctx.t.taint_of(n)
            if s:
                out.append(_f("CMD_INJ", n, "high", source=s, guard="no escapeshellarg()", sink="backtick operator",
                              reason="Request data inside backticks runs in a shell; use escapeshellarg()."))
        elif t == "echo_statement":
            for c in n.named_children:
                if c.type == "sequence_expression":
                    for cc in c.named_children:
                        _xss_expr(ctx, cc, "echo", out)
                else:
                    _xss_expr(ctx, c, "echo", out)
        elif t == "print_intrinsic" and n.named_children:
            _xss_expr(ctx, n.named_children[0], "print", out)
        elif t == "exit_statement" and n.named_children:
            _xss_expr(ctx, n.named_children[0], "exit()/die()", out)
        elif t == "expression_statement" and n.prev_sibling is not None and ctx.text(n.prev_sibling) == "<?=":
            _xss_expr(ctx, n.named_children[0], "<?= ?>", out)
        elif t == "expression_statement" and n.prev_sibling is not None and n.prev_sibling.type == "text_interpolation" \
                and ctx.text(n.prev_sibling).rstrip().endswith("<?="):
            _xss_expr(ctx, n.named_children[0], "<?= ?>", out)
        elif t == "object_creation_expression":
            cls = n.named_children[0] if n.named_children else None
            if cls is not None and ctx.text(cls).lstrip("\\").endswith("RedirectResponse"):
                args = call_args(n)
                _redirect(ctx, n, "", "RedirectResponse", args, out)
        elif t == "array_element_initializer":
            _array_pairs(ctx, n, out)
        elif t in {"assignment_expression"}:
            left = n.child_by_field_name("left")
            if left is not None and left.type in {"variable_name", "member_access_expression"}:
                nm = ctx.text(left.child_by_field_name("name") if left.type == "member_access_expression" else left)
                _secret(ctx, n, nm, n.child_by_field_name("right"), out)
        elif t in {"property_element", "const_element"}:
            kids = n.named_children
            if len(kids) >= 2:
                _secret(ctx, n, ctx.text(kids[0]), kids[-1], out)
    from .extra import analyze_security
    out += analyze_security(root, src, ctx.t)
    return out


def _xxe(n, what):
    return _f("XXE", n, "medium", source=what, guard="external entities enabled", sink="XML parser",
              reason="Entity substitution lets a crafted XML document read local files or reach internal hosts. "
                     "Drop LIBXML_NOENT and keep the entity loader disabled.")


BLADE_RAW_RE = re.compile(r"\{!!(.*?)!!\}", re.S)
BLADE_SOURCE_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)|\brequest\(|\$request->|Request::|old\(")


def analyze_blade(text: str) -> list[dict]:
    out = []
    for m in BLADE_RAW_RE.finditer(text):
        expr = m.group(1).strip()
        if BLADE_SOURCE_RE.search(expr) and not re.search(r"\be\(|htmlspecialchars|clean|purify|sanitiz", expr):
            line = text.count("\n", 0, m.start()) + 1
            f = make_finding("XSS_RAW_HTML", line, severity="high", source=short(expr, 60),
                             guard="{!! !!} skips Blade escaping", sink="HTML output",
                             reason="Unescaped request data in a Blade template runs attacker script; use {{ }}.")
            f["module"] = MODULE
            out.append(f)
    return out
