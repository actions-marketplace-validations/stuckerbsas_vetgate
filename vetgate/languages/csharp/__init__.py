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
}



def _focus_module(focus: str):
    from . import debug, practices, quality, security
    return {"security": security, "debug": debug, "quality": quality, "practices": practices}[focus]


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    """Return (findings, syntax_errors)."""
    code = source.decode("utf-8", errors="ignore")
    root = cs_parser.parse(source).root_node
    findings: list[dict] = []
    for focus in focuses:
        if focus not in FOCUSES:
            continue
        findings.extend(_focus_module(focus).analyze(
            root, source, code,
            include_dapper=bool(options.get("include_dapper", False)),
        ))
    return findings, root.has_error
