"""PHP debug / quality rules (all low; reported, never blocking).

DEBUG_CONSOLE_OUTPUT  var_dump / print_r / var_export (without return=true) / dd / dump / debug_zval_dump
EMPTY_CATCH_BLOCK     catch (...) { } with no statement and no comment
SELF_RECURSION        a function or method that calls itself
OVERLONG_METHOD       own body over 80 lines or 15 branch points (nested closures excluded)
"""
from ...core import make_finding
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name, enclosing, iter_nodes, line_of, node_text

DEBUG_FUNCS = {"var_dump", "print_r", "var_export", "dd", "dump", "debug_zval_dump", "ddd", "debug_print_backtrace"}
OVERLONG_LINES = 80
OVERLONG_BRANCHES = 15
BRANCH_TYPES = {"if_statement", "else_if_clause", "for_statement", "foreach_statement", "while_statement",
                "do_statement", "case_statement", "catch_clause", "conditional_expression", "match_conditional_expression"}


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
        if c.type not in CALL_TYPES or enclosing(c, FUNCTION_LIKE - {"arrow_function"}).id != fn.id:
            continue
        recv, cname = call_name(c, src)
        if cname != name:
            continue
        if fn.type == "function_definition" and c.type == "function_call_expression":
            return c
        if fn.type == "method_declaration" and recv in {"$this", "self", "static"}:
            return c
    return None


def analyze(root, src: bytes, focuses: list[str]) -> list[dict]:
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
                branches = 0
                stack = list(body.children)
                while stack:
                    c = stack.pop()
                    if c.type in FUNCTION_LIKE:
                        continue
                    branches += c.type in BRANCH_TYPES or (c.type in {"&&", "||", "and", "or"})
                    stack.extend(c.children)
                if lines > OVERLONG_LINES or branches > OVERLONG_BRANCHES:
                    out.append(_f("OVERLONG_METHOD", n, "php-quality",
                                  source=f"function of {lines} lines, {branches} branches",
                                  guard=f"exceeds {OVERLONG_LINES} lines or {OVERLONG_BRANCHES} branch points",
                                  sink="maintainability",
                                  reason="Long, branchy functions are hard to review and test; extract steps."))
    return out
