"""PHP debug / quality rules (all low; reported, never blocking).

DEBUG_CONSOLE_OUTPUT  var_dump / print_r / var_export (without return=true) / dd / dump / debug_zval_dump
EMPTY_CATCH_BLOCK     catch (...) { } with no statement and no comment
SELF_RECURSION        a function or method that calls itself
OVERLONG_METHOD       own body over overlong_method_lines (default 80) lines; branch density is HIGH_COMPLEXITY
"""
from ...core import make_finding
from ...thresholds import get as threshold
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name, enclosing, iter_nodes, line_of, node_text

_CLOSURES = {"arrow_function", "anonymous_function", "anonymous_function_creation_expression"}  # callbacks belong to their parent
DEBUG_FUNCS = {"var_dump", "print_r", "var_export", "dd", "dump", "debug_zval_dump", "ddd", "debug_print_backtrace"}


def _f(rule, node, module, **kw):
    f = make_finding(rule, line_of(node), severity="low", **kw)
    f["module"] = module
    return f


def _self_call(fn, src: bytes):
    name_n = fn.child_by_field_name("name")
    body = fn.child_by_field_name("body")
    if name_n is None or body is None:
        return None
    name = node_text(name_n, src)
    for c in iter_nodes(body):
        if c.type not in CALL_TYPES or enclosing(c, FUNCTION_LIKE - _CLOSURES).id != fn.id:
            continue
        recv, cname = call_name(c, src)
        if cname != name:
            continue
        if fn.type == "function_definition" and c.type == "function_call_expression":
            return c
        if fn.type == "method_declaration" and recv in {"$this", "self", "static"}:
            return c
    return None


def analyze(root, src: bytes, focuses: list[str], thresholds: dict | None = None) -> list[dict]:
    max_lines = threshold(thresholds, "overlong_method_lines")
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if "debug" in focuses and t == "function_call_expression":
            _, name = call_name(n, src)
            name = name.lower()
            args = call_args(n)
            if name in DEBUG_FUNCS and not (name in {"print_r", "var_export"} and len(args) > 1):
                out.append(_f("DEBUG_CONSOLE_OUTPUT", n, "php-debug", source=f"{name}(...)",
                              guard="debug dump instead of a logger", sink="HTTP response / stdout",
                              reason="Leftover dumps leak internal data to users and break responses; remove them "
                                     "or use a PSR-3 logger."))
        if "quality" not in focuses:
            continue
        if t == "catch_clause":
            body = n.child_by_field_name("body")
            if body is not None and not body.named_children:
                out.append(_f("EMPTY_CATCH_BLOCK", n, "php-quality", source="catch { }",
                              guard="exception swallowed silently", sink="error handling",
                              reason="Swallowed exceptions hide failures; log, rethrow, or comment why it is safe."))
        elif t in {"function_definition", "method_declaration"}:
            call = _self_call(n, src)
            if call is not None:
                nm = node_text(n.child_by_field_name("name"), src)
                out.append(_f("SELF_RECURSION", call, "php-quality", source=f"{nm}() calls itself",
                              guard="recursion depth depends on the input", sink="call stack",
                              reason="Deep or cyclic input exhausts the stack; use a loop with an explicit stack "
                                     "or a depth limit."))
            body = n.child_by_field_name("body")
            if body is not None:
                lines = body.end_point[0] - body.start_point[0] + 1
                if lines > max_lines:
                    out.append(_f("OVERLONG_METHOD", n, "php-quality",
                                  source=f"function of {lines} lines",
                                  guard=f"exceeds {max_lines} lines",
                                  sink="maintainability",
                                  reason="Long functions are hard to review and test; extract steps."))
    return out
