"""C# / .NET language pack: tree-sitter AST and intra-procedural taint."""
from pathlib import Path

from .common import cs_parser, is_test_file  # noqa: F401

NAME = "csharp"
EXTENSIONS = {".cs"}
FOCUSES = {
    "security": "csharp-security",
    "debug": "csharp-debug",
    "quality": "csharp-quality",
    "practices": "csharp-practices",
    "performance": "csharp-performance",
}



def _focus_module(focus: str):
    from . import debug, performance, practices, quality, security
    return {"security": security, "debug": debug, "quality": quality, "practices": practices,
            "performance": performance}[focus]


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    """Return (findings, syntax_errors)."""
    from ...projectfacts import set_scope
    set_scope(options)
    code = source.decode("utf-8", errors="ignore")
    root = cs_parser.parse(source).root_node
    findings: list[dict] = []
    for focus in focuses:
        if focus not in FOCUSES or focus == "performance":
            continue
        findings.extend(_focus_module(focus).analyze(
            root, source, code,
            include_dapper=bool(options.get("include_dapper", False)) or b"using Dapper" in source,
            thresholds=options.get("thresholds"),
        ))
    if {"quality", "performance"} & set(focuses):  # one walk: structure rules (quality) + loop rules (performance)
        findings.extend(_focus_module("performance").analyze(root, source, code, thresholds=options.get("thresholds"),
                                                             focuses=focuses))
    concat_lines = {f["line"] for f in findings if f["rule"] == "STRING_CONCAT_IN_LOOP"}
    if concat_lines:  # string += is already reported by practices: STRING_CONCAT_IN_LOOP
        findings = [f for f in findings if not (f["rule"] == "LOOP_INVARIANT_WORK" and f["line"] in concat_lines)]
    from . import cost, parity
    if "security" in focuses:
        from . import archive, hardening, payments
        findings.extend(archive.analyze(root, source, code))
        findings.extend(hardening.analyze(root, source, code, path))
        findings.extend(cost.analyze_cost(root, source, code))
        findings.extend(parity.analyze_security(root, source, code))
        findings.extend(payments.analyze(root, source, path))
        from ...web import webshell
        findings.extend(webshell(code, NAME, "csharp-security"))
    if "practices" in focuses:
        findings.extend(parity.analyze_practices(root, source, code))
    if "quality" in focuses:
        from ...core import overlong_file
        findings.extend(cost.analyze_recursion(root, source))
        findings.extend(overlong_file(source, NAME, (options.get("thresholds") or {}).get("overlong_file_lines")))
    from ...web import yield_to
    findings = yield_to(findings)
    from ... import agentic
    findings.extend(agentic.analyze(root, source, NAME, path, focuses, agentic.is_test_path(path, is_test_file), options))
    return findings, root.has_error
