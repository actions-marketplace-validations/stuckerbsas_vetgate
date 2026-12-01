"""nodejs debug / quality / practices rules (all low; reported, never blocking)."""
import re

from .common import NEXT_HANDLER_NAMES, FUNCTION_LIKE, callee, call_args, enclosing, iter_nodes, line_of, make_finding, node_text

SYNC_FS = {"readFileSync", "writeFileSync", "appendFileSync", "existsSync", "readdirSync", "statSync",
           "mkdirSync", "unlinkSync", "copyFileSync", "execSync", "spawnSync"}


def _f(rule, node, module, **kw):
    f = make_finding(rule, line_of(node), severity="low", **kw)
    f["module"] = module
    return f


_REQ_PARAMS = {"req", "request", "ctx", "context"}
_RES_PARAMS = {"res", "response", "reply", "next"}
_NEST_ROUTE_DECORATORS = {"Get", "Post", "Put", "Patch", "Delete", "All", "Head", "Options"}


def _is_request_function(fn, src: bytes) -> bool:
    """A function that is a request handler by shape: Next.js `export function POST()`, Nest `@Get()` method, or the
    (req, res[, next]) / (request, reply) / (ctx, next) signature of Express, Fastify and Koa handlers and middleware."""
    name = _fn_name(fn, src)
    if name in NEXT_HANDLER_NAMES:
        return True
    if fn.type == "method_definition" and any(
            c.type == "decorator" and re.match(r"@(\w+)", node_text(c, src)) and
            re.match(r"@(\w+)", node_text(c, src)).group(1) in _NEST_ROUTE_DECORATORS for c in fn.children):
        return True
    plist = fn.child_by_field_name("parameters")
    if plist is None:
        return False
    names = []
    for c in plist.children:
        if c.type == "required_parameter" or c.type == "optional_parameter":
            c = c.child_by_field_name("pattern") or c
        if c.type == "identifier":
            names.append(node_text(c, src))
    return len(names) >= 2 and names[0] in _REQ_PARAMS and names[1] in _RES_PARAMS


def _in_handler(node, src: bytes) -> bool:
    fn = enclosing(node, FUNCTION_LIKE)
    while fn is not None:
        if _is_request_function(fn, src):
            return True
        p = fn.parent
        if p is not None and p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
            recv, name = callee(p.parent, src)
            if name in {"get", "post", "put", "patch", "delete", "all", "use"}:
                return True
        fn = enclosing(fn, FUNCTION_LIKE)
    return False


def _fn_name(n, src: bytes) -> str | None:
    if n.type in {"function_declaration", "method_definition", "generator_function_declaration"}:
        name = n.child_by_field_name("name")
        return node_text(name, src) if name is not None else None
    if n.type in {"arrow_function", "function_expression"} and n.parent is not None and             n.parent.type == "variable_declarator":
        name = n.parent.child_by_field_name("name")
        return node_text(name, src) if name is not None and name.type == "identifier" else None
    return None


def _self_call(fn, name: str, src: bytes):
    body = fn.child_by_field_name("body")
    if body is None:
        return None
    for c in iter_nodes(body):
        if c.type == "call_expression":
            recv, cname = callee(c, src)
            if cname == name and recv == ("this" if fn.type == "method_definition" else "") and enclosing(c, FUNCTION_LIKE).id == fn.id:
                return c
    return None


def analyze(root, src: bytes, focuses: list[str], **_) -> list[dict]:
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if "quality" in focuses and t in FUNCTION_LIKE:
            name = _fn_name(n, src)
            call = _self_call(n, name, src) if name else None
            if call is not None:
                out.append(_f("SELF_RECURSION", call, "nodejs-quality", source=f"{name}() calls itself",
                              guard="recursion depth depends on the input", sink="call stack",
                              reason="Deep or malformed input (nested JSON, cyclic data) overflows the stack; use a loop "
                                     "with an explicit stack, or a depth limit."))
        if t == "call_expression":
            recv, name = callee(n, src)
            if "debug" in focuses and recv == "console" and name in {"log", "debug", "dir", "trace", "table"}:
                out.append(_f("DEBUG_CONSOLE_OUTPUT", n, "nodejs-debug", source=f"console.{name}(...)",
                              guard="debug print instead of a logger", sink="process stdout",
                              reason="Leftover console output skips log levels and redaction and can leak request data."))
            if "practices" in focuses:
                if name in SYNC_FS and _in_handler(n, src):
                    out.append(_f("SYNC_IO_IN_HANDLER", n, "nodejs-practices", source=f"{name}(...) inside a request handler",
                                  guard="blocking I/O on the event loop", sink="all concurrent requests",
                                  reason="Sync I/O in a handler blocks every other request until it finishes; use the async API."))
                if name == "then" and n.parent is not None and n.parent.type == "expression_statement" and \
                        ".catch(" not in node_text(n, src) and len(call_args(n)) < 2:
                    out.append(_f("PROMISE_WITHOUT_CATCH", n, "nodejs-practices", source=".then(...) with no .catch()",
                                  guard="rejection not handled", sink="unhandled promise rejection",
                                  reason="An unhandled rejection crashes the process (Node 15+) or silently loses the error. Add .catch or await in try/catch."))
                if name == "exit" and recv == "process" and _in_handler(n, src):
                    out.append(_f("PROCESS_EXIT_IN_HANDLER", n, "nodejs-practices", source="process.exit() in a request handler",
                                  guard="request input can stop the server", sink="service availability",
                                  reason="One bad request takes the whole server down; return an error response instead."))
        elif t == "new_expression":
            _, name = callee(n, src)
            if "practices" in focuses and name == "Buffer":
                out.append(_f("DEPRECATED_BUFFER_CTOR", n, "nodejs-practices", source="new Buffer(...)",
                              guard="deprecated, may expose uninitialized memory", sink="memory contents",
                              reason="new Buffer(n) can return uninitialized memory; use Buffer.alloc / Buffer.from."))
            if "practices" in focuses and name == "Promise":
                args = call_args(n)
                if args and args[0].type in {"arrow_function", "function_expression"} and \
                        node_text(args[0], src).lstrip().startswith("async"):
                    out.append(_f("ASYNC_PROMISE_EXECUTOR", n, "nodejs-practices", source="new Promise(async (...) => ...)",
                                  guard="async executor", sink="error propagation",
                                  reason="Errors thrown inside an async executor are not turned into rejections; the promise may never settle."))
        elif t == "catch_clause" and "quality" in focuses:
            body = n.child_by_field_name("body")
            if body is not None and not [c for c in body.children if c.is_named]:
                out.append(_f("EMPTY_CATCH_BLOCK", n, "nodejs-quality", source="catch { }",
                              guard="error swallowed with no logging, rethrow or comment", sink="error handling",
                              reason="Swallowed errors hide failures; log, rethrow, or add a comment saying why ignoring is safe."))
        elif t == "comment" and "debug" in focuses:
            txt = node_text(n, src)
            if re.search(r"^(?://+|/\*+|\*)\s*(TODO|FIXME|HACK|XXX)\b|\b(TODO|FIXME|HACK|XXX)\s*[:(]", txt) and \
                    re.search(r"(?i)auth|permission|role|admin|validat|sanitiz|csrf|cors|ssl|tls|cert|token|secret|password|security|bypass|skip|disable", txt):
                out.append(_f("SECURITY_BYPASS_TODO", n, "nodejs-debug", source=txt.strip("/* ")[:100],
                              guard="pending marker on a security-relevant path", sink="auth / validation control flow",
                              reason="TODO/FIXME next to auth or validation usually means a check was skipped to make code run."))
    return out
