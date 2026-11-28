"""Baseline parity rules for Node.js (see docs/rules/baseline.md).

security: INSECURE_DESERIALIZATION, XXE, REGEX_INJECTION, ENDPOINT_NO_AUTH (low)
debug:    TEST_STUB_LEAK
quality:  ASYNC_NO_TRY_CATCH, OVERLONG_METHOD
"""
import re

from ..csharp.debug import STUB_NAME_RE, STUB_VALUE_RE
from .common import (FUNCTION_LIKE, STRING_NODES, TaintAnalyzer, callee, call_args, iter_nodes, line_of,
                     literal_text, make_finding, node_text, object_props)

MUTATING = {"post", "put", "patch", "delete", "del"}
ROUTER_RE = re.compile(r"^(?:app|router|server|api|routes?|fastify)$")
AUTH_HINT_RE = re.compile(r"(?i)auth|passport|session|jwt|guard|protect|requireUser|ensureLogged|isLogged|"
                          r"verifyToken|clerk|nextauth|getServerSession|currentUser|apiKey|requireAdmin|permission")
ASYNC_SAFE_RE = re.compile(r"express-async-errors|asyncHandler|catchAsync|wrapAsync|asyncWrap|"
                           r"fastify|@nestjs|hono|koa|next/server|express@5|\"express\":\s*\"\^?5")
OVERLONG_LINES = 80
OVERLONG_BRANCHES = 15
BRANCH_TYPES = {"if_statement", "for_statement", "for_in_statement", "while_statement", "do_statement",
                "switch_case", "catch_clause", "ternary_expression"}


def _f(rule, node, sev, module, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = module
    return f


def analyze_security(root, src: bytes, taint: TaintAnalyzer) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    out = []
    no_comments = re.sub(r"/\*.*?\*/|//[^\n]*", "", code, flags=re.S)
    file_has_auth = bool(AUTH_HINT_RE.search(no_comments))
    for n in iter_nodes(root):
        if n.type not in {"call_expression", "new_expression"}:
            continue
        recv, name = callee(n, src)
        args = call_args(n)
        # INSECURE_DESERIALIZATION
        if (name in {"unserialize", "deserialize"} and re.search(r"node-serialize|serialize-javascript|funcster|cryo", code)) \
                or (recv in {"yaml", "YAML", "jsyaml", "jsYaml"} and name == "load" and args and
                    re.search(r"js-yaml['\"]", code) and re.search(r"DEFAULT_FULL_SCHEMA|unsafe", node_text(n, src))):
            origin = taint.taint_at(n, args[0]) if args else None
            out.append(_f("INSECURE_DESERIALIZATION", n, "high" if origin else "medium", "nodejs-security",
                          source=origin or f"{name}(...) of serialized data",
                          guard="deserializer that can run functions / build arbitrary objects",
                          sink=f"{recv + '.' if recv else ''}{name}",
                          reason="node-serialize style deserializers execute embedded functions: remote code "
                                 "execution if the data is attacker controlled. Use JSON.parse."))
        # XXE
        if name in {"parseXml", "parseXmlString", "parseXmlAsync"} and args[1:] and \
                re.search(r"\bnoent\s*:\s*true", node_text(args[1], src)):
            out.append(_f("XXE", n, "high", "nodejs-security", source=f"{name}(..., {{ noent: true }})",
                          guard="external entities expanded", sink="XML parser (libxmljs)",
                          reason="noent:true resolves external entities: local file read and SSRF from XML input."))
        # REGEX_INJECTION
        if n.type == "new_expression" and name == "RegExp" and args:
            arg_txt = node_text(args[0], src)
            origin = taint.taint_at(n, args[0])
            if origin and not re.search(r"(?i)escape|quote|sanitiz", arg_txt):
                out.append(_f("REGEX_INJECTION", n, "medium", "nodejs-security", source=origin,
                              guard="request data compiled as a regex without escaping",
                              sink="new RegExp(...)",
                              reason="A crafted pattern causes catastrophic backtracking (ReDoS) that blocks the event "
                                     "loop; escape it (lodash.escapeRegExp) or use a literal string match."))
        # ENDPOINT_NO_AUTH (low)
        if n.type == "call_expression" and name in MUTATING and ROUTER_RE.match(recv) and len(args) == 2 and \
                args[0].type in STRING_NODES and args[1].type in FUNCTION_LIKE and not file_has_auth:
            out.append(_f("ENDPOINT_NO_AUTH", n, "low", "nodejs-security",
                          source=f"{recv}.{name}({literal_text(args[0], src)!r}) with no middleware",
                          guard="no authentication middleware in the route or the file",
                          sink="state-changing endpoint",
                          reason="A write endpoint with no auth middleware is callable by anyone; add one, or mark it "
                                 "public on purpose with a vetgate-ignore comment."))
    return out


def analyze_practices(root, src: bytes, focuses: list[str], thresholds: dict | None = None) -> list[dict]:
    th = thresholds or {}
    max_lines = th.get("overlong_method_lines", OVERLONG_LINES)
    max_branches = th.get("overlong_method_branches", OVERLONG_BRANCHES)
    code = src.decode("utf-8", errors="ignore")
    out = []
    async_safe = bool(ASYNC_SAFE_RE.search(code))
    for n in iter_nodes(root):
        t = n.type
        if "debug" in focuses and t in {"variable_declarator", "pair", "assignment_expression"}:
            key = n.child_by_field_name("name") or n.child_by_field_name("key") or n.child_by_field_name("left")
            val = n.child_by_field_name("value") or n.child_by_field_name("right")
            if key is not None and val is not None and val.type in STRING_NODES:
                kname = node_text(key, src).split(".")[-1].strip("'\"")
                lit = literal_text(val, src)
                if STUB_NAME_RE.search(kname) and lit and STUB_VALUE_RE.match(lit):
                    out.append(_f("TEST_STUB_LEAK", n, "low", "nodejs-debug", source=f"{kname} = \"{lit}\"",
                                  guard="placeholder credential in non-test code",
                                  sink="authentication / credential use",
                                  reason="A dummy credential in production code either fails at runtime or becomes "
                                         "a guessable real one; load it from configuration."))
        if "quality" not in focuses or t not in FUNCTION_LIKE:
            continue
        body = n.child_by_field_name("body")
        if body is None:
            continue
        # Own size only: nested functions (callbacks, components, module wrappers) are measured on their own.
        lines = n.end_point[0] - n.start_point[0] + 1
        branches, jsx, stack = 0, False, list(body.children)
        while stack:
            c = stack.pop()
            if c.type in FUNCTION_LIKE or c.type in {"class_declaration", "class"}:
                lines -= c.end_point[0] - c.start_point[0] + 1
                continue
            if c.type in {"jsx_element", "jsx_self_closing_element"}:
                jsx = True
                continue
            branches += c.type in BRANCH_TYPES
            stack.extend(c.children)
        if not jsx and (lines > max_lines or branches > max_branches):
            out.append(_f("OVERLONG_METHOD", n, "low", "nodejs-quality", source=f"function of {lines} lines, {branches} branches",
                          guard=f"exceeds {max_lines} lines or {max_branches} branch points",
                          sink="maintainability", reason="Long functions hide bugs; split by responsibility."))
        # async Express handler with await and no try/catch: a rejection never reaches the error middleware (Express 4)
        p = n.parent
        if not async_safe and node_text(n, src).lstrip().startswith("async") and p is not None and \
                p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
            recv, name = callee(p.parent, src)
            inner = [c for c in iter_nodes(body) if c.type in {"await_expression", "try_statement"}]
            if name in MUTATING | {"get", "all", "use"} and ROUTER_RE.match(recv) and \
                    any(c.type == "await_expression" for c in inner) and not any(c.type == "try_statement" for c in inner):
                out.append(_f("ASYNC_NO_TRY_CATCH", n, "low", "nodejs-quality", source=f"async {recv}.{name} handler",
                              guard="await with no try/catch and no async error wrapper",
                              sink="Express error handling",
                              reason="In Express 4 a rejected await is an unhandled rejection: the request hangs or "
                                     "the process crashes. Wrap in try/catch, use asyncHandler, or upgrade to Express 5."))
    return out
