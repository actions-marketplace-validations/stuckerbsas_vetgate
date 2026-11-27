"""csharp-debug: LLM / developer leftover hygiene (low severity, pre-commit)."""
import re

from .common import (
    STRING_NODES, enclosing, invocation_name, iter_nodes, line_of, make_finding, node_text, short,
)

MODULE = "csharp-debug"
SEVERITY = "low"

DEBUG_OUTPUT_CLASSES = {"Console", "Debug", "Trace"}
DEBUG_OUTPUT_METHODS = {"WriteLine", "Write", "Print", "TraceInformation", "TraceWarning", "TraceError"}

# Case-sensitive marker at the start of the comment, or followed by ':' / '(' (avoids Spanish "TODO" = "all").
TODO_RE = re.compile(r"^(?://+|/\*+|\*)\s*(TODO|FIXME|HACK|XXX)\b|\b(TODO|FIXME|HACK|XXX)\s*[:(]")
SECURITY_WORDS_RE = re.compile(
    r"auth|login|permission|role|admin|validat|sanitiz|csrf|xsrf|cors|ssl|tls|cert|token|secret|password|"
    r"encrypt|security|tenant|rls|bypass|skip|disable",
    re.IGNORECASE,
)
BYPASS_FLAG_RE = re.compile(
    r"^(?:is_?admin|is_?super_?user|skip_?auth\w*|bypass_?\w*|disable_?(?:auth|security|validation|ssl|cert)\w*|"
    r"no_?auth|allow_?all|auth_?disabled|ignore_?(?:auth|ssl|cert)\w*|mock_?\w*|use_?mock\w*|fake_?\w*)$",
    re.IGNORECASE,
)

STUB_NAME_RE = re.compile(r"passw|pwd|secret|token|api_?key|client_?secret|credential", re.IGNORECASE)
STUB_VALUE_RE = re.compile(
    r"^(?:test|dummy|fake|mock|sample|changeme|change_me|password\d*|passw0rd|admin|secret|letmein|qwerty|"
    r"123456\d*|abc123|foo|bar|todo|xxx+|test[-_]?\w*|dummy[-_]?\w*|fake[-_]?\w*|mock[-_]?\w*)$",
    re.IGNORECASE,
)
STUB_CLASS_RE = re.compile(r"^(?:Mock|Fake|Stub|Dummy)[A-Z]\w*$|^\w+(?:Mock|Fake|Stub)$")
ZERO_GUID_RE = re.compile(r"^0{8}-0{4}-0{4}-0{4}-0{11}[1-9a-f]$", re.IGNORECASE)


def _literal_value(node, src: bytes) -> str:
    txt = node_text(node, src)
    return txt.strip('@$"\'')


def analyze(root, src: bytes, code: str, **_) -> list[dict]:
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if t == "invocation_expression":
            recv, name = invocation_name(n, src)
            cls = recv.split(".")[-1]
            if cls in DEBUG_OUTPUT_CLASSES and name in DEBUG_OUTPUT_METHODS:
                out.append(make_finding(
                    "DEBUG_CONSOLE_OUTPUT", line_of(n),
                    source=f"{cls}.{name}(...)",
                    guard="debug print instead of ILogger",
                    sink="process stdout / debug listeners",
                    reason=("Leftover debug output bypasses log levels, structured logging and redaction; it can "
                            "leak request data to container logs. Use ILogger<T> or remove it."),
                ))
        elif t == "comment":
            txt = node_text(n, src)
            m = TODO_RE.search(txt)
            if m and SECURITY_WORDS_RE.search(txt):
                out.append(make_finding(
                    "SECURITY_BYPASS_TODO", line_of(n),
                    source=short(txt.strip("/* \t"), 100),
                    guard=f"{m.group(1) or m.group(2)} marker on a security-relevant code path",
                    sink="authentication / validation control flow",
                    reason=("A pending TODO/FIXME/HACK next to auth or validation usually means a check was "
                            "skipped or stubbed to make code run; confirm it is not shipping disabled."),
                ))
        elif t in {"variable_declarator", "assignment_expression"}:
            if t == "variable_declarator":
                name_node = n.child_by_field_name("name")
                vals = [c for c in n.children if c.is_named and c is not name_node]
            else:
                name_node = n.child_by_field_name("left")
                vals = [n.child_by_field_name("right")] if n.child_by_field_name("right") is not None else []
                op = n.child_by_field_name("operator")
                if op is not None and node_text(op, src) != "=":
                    continue
            if name_node is None or not vals:
                continue
            name = node_text(name_node, src).split(".")[-1].lstrip("_")
            val = vals[-1]
            if val.type == "boolean_literal" and node_text(val, src) == "true" and BYPASS_FLAG_RE.match(name):
                out.append(make_finding(
                    "SECURITY_BYPASS_TODO", line_of(n),
                    source=f"{name} = true",
                    guard="hardcoded bypass / privilege / mock flag",
                    sink="authorization or validation decision",
                    reason=("A literal true on a bypass/admin/mock flag forces the privileged branch for every "
                            "caller; it is typical of debugging shortcuts left in by an LLM or developer."),
                ))
            elif val.type in STRING_NODES and STUB_NAME_RE.search(name):
                lit = _literal_value(val, src)
                if lit and STUB_VALUE_RE.match(lit):
                    out.append(make_finding(
                        "TEST_STUB_LEAK", line_of(n),
                        source=f"{name} = \"{lit}\"",
                        guard="placeholder credential in non-test code",
                        sink="authentication / credential use",
                        reason=("A dummy credential in production code either fails at runtime or, worse, becomes "
                                "a real well-known password. Read it from configuration."),
                    ))
            elif (val.type in STRING_NODES and ZERO_GUID_RE.match(_literal_value(val, src))
                  and enclosing(n, {"field_declaration", "property_declaration"}) is None):
                # Named const/static sentinels (e.g. SystemUserId) are deliberate; only flag inline locals.
                out.append(make_finding(
                    "TEST_STUB_LEAK", line_of(n),
                    source=f"{name} = \"{_literal_value(val, src)}\"",
                    guard="hardcoded sequential test GUID",
                    sink="entity / tenant identity",
                    reason="Sequential placeholder IDs are a hallmark of test data copied into runtime code.",
                ))
        elif t == "class_declaration":
            name_node = n.child_by_field_name("name")
            cname = node_text(name_node, src) if name_node is not None else ""
            if STUB_CLASS_RE.match(cname):
                out.append(make_finding(
                    "TEST_STUB_LEAK", line_of(n),
                    source=f"class {cname}",
                    guard="mock/fake/stub type outside a test project",
                    sink="production assembly",
                    reason=("Test doubles shipped in a production assembly can be wired by DI by mistake and "
                            "return canned data (or skip checks) at runtime."),
                ))
    for f in out:
        f["severity"] = SEVERITY
        f["module"] = MODULE
    return out
