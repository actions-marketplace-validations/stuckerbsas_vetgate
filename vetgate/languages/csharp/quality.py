"""csharp-quality: resilience and maintainability signals (low severity, opt-in)."""
import re

from .common import has_descendant_type, iter_nodes, line_of, make_finding, node_text

MODULE = "csharp-quality"
SEVERITY = "low"

OVERLONG_LINES = 80
OVERLONG_BRANCHES = 15
BRANCH_TYPES = {
    "if_statement", "switch_section", "switch_expression_arm", "conditional_expression",
    "for_statement", "foreach_statement", "while_statement", "do_statement", "catch_clause",
}
LOGIC_OP_RE = re.compile(r"&&|\|\||\?\?")


def analyze(root, src: bytes, code: str, thresholds: dict | None = None, **_) -> list[dict]:
    th = thresholds or {}
    max_lines = th.get("overlong_method_lines", OVERLONG_LINES)
    max_branches = th.get("overlong_method_branches", OVERLONG_BRANCHES)
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if t in {"method_declaration", "local_function_statement"}:
            name_node = n.child_by_field_name("name")
            mname = node_text(name_node, src) if name_node is not None else "?"
            header = node_text(n, src).split("{", 1)[0]
            body = n.child_by_field_name("body")
            if re.search(r"\basync\b", header) and body is not None and body.type == "block":
                if not has_descendant_type(body, "try_statement") and not has_descendant_type(body, "throw_statement"):
                    out.append(make_finding(
                        "ASYNC_NO_TRY_CATCH", line_of(n),
                        source=f"async method '{mname}'",
                        guard="no local try/catch or explicit throw boundary",
                        sink="awaited I/O failure path",
                        reason=("Exceptions from awaited calls propagate unhandled; acceptable when a global "
                                "middleware handles them, otherwise add a local error boundary."),
                    ))
            if body is not None:
                n_lines = body.end_point[0] - body.start_point[0] + 1
                branches = sum(1 for d in iter_nodes(body) if d.type in BRANCH_TYPES)
                branches += len(LOGIC_OP_RE.findall(node_text(body, src)))
                if n_lines > max_lines or branches > max_branches:
                    out.append(make_finding(
                        "OVERLONG_METHOD", line_of(n),
                        source=f"method '{mname}' ({n_lines} lines, {branches} branch points)",
                        guard=f"exceeds {max_lines} lines or {max_branches} branch points",
                        sink="maintainability / reviewability",
                        reason=("Long, branch-dense methods (common in unrefactored LLM output) hide edge cases "
                                "and make diffs hard to review; extract cohesive helpers."),
                    ))
        elif t == "catch_clause":
            body = n.child_by_field_name("body") or next((c for c in n.children if c.type == "block"), None)
            if body is None:
                continue
            inner = [c for c in body.children if c.is_named]
            if not inner:
                decl = next((c for c in n.children if c.type == "catch_declaration"), None)
                out.append(make_finding(
                    "EMPTY_CATCH_BLOCK", line_of(n),
                    source=f"catch {node_text(decl, src) if decl is not None else '(all)'}",
                    guard="exception swallowed: no logging, rethrow or recovery (and no explaining comment)",
                    sink="error handling",
                    reason=("Silently swallowed exceptions hide failures and leave state half-updated; log, "
                            "rethrow, or add a comment stating why ignoring is safe."),
                ))
    for f in out:
        f["severity"] = SEVERITY
        f["module"] = MODULE
    return out
