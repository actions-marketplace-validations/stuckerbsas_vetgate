"""Razor views pack (.cshtml / .razor): unencoded HTML output (XSS_RAW_HTML).

Razor encodes `@expr` by default; XSS comes from explicitly raw output: `@Html.Raw(...)`,
`(MarkupString)...` and `new MarkupString(...)`. Line-based with balanced-paren argument extraction.
"""
import re
from pathlib import Path

from ...core import make_finding
from ..csharp.common import is_test_file  # noqa: F401

NAME = "razor"
EXTENSIONS = {".cshtml", ".razor"}
FOCUSES = {"security": "razor-security", "practices": "razor-practices"}

RAW_START_RE = re.compile(r"Html\.Raw\s*\(|new\s+MarkupString\s*\(|\(\s*MarkupString\s*\)\s*")
SAFE_ARG_RE = re.compile(
    r"^\s*(?:@?\"[^\"]*\"|(?:string\.Format\(\s*)?(?:[\w.]*\.)?T\(|Url\.\w+\(|Html\.(?:Action|Partial|ActionLink|RouteLink)|'[^']*'|nameof\(|Localizer\[|L\[|T\[|_localizer|Resources?\.|SharedResources|"
    r"Json\.Serialize\(|JsonSerializer\.Serialize\(|JsonConvert\.SerializeObject\(|Html\.Encode|HtmlEncoder|"
    r"[\w.]*[Ss]anitiz\w*\(|[\w.]*[Ee]ncode\w*\(|string\.Empty|\"\"|null)")
MONEY_ARG_RE = re.compile(r"^[\w.?]*\.\w*(?:Price|Total|Tax|Discount|Amount|Subtotal|Fee)\w*$")  # server-formatted money
REQUEST_RE = re.compile(r"\b(?:Request|Context\.Request|HttpContext\.Request|ViewContext\.HttpContext\.Request|"
                        r"Query|Form|RouteData|QueryString)\b")


def _arg_after(text: str, start: int, cast: bool) -> str:
    """Balanced-parenthesis argument starting at text[start] (inside '(' for calls; expression for casts)."""
    if cast:
        m = re.match(r"[\w.\[\]\"()?!]+", text[start:])
        return m.group(0) if m else ""
    depth, i = 1, start
    while i < len(text) and depth:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
        i += 1
    return text[start:i - 1]


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    from ...markup import analyze as markup_analyze
    text = source.decode("utf-8", errors="ignore")
    findings = markup_analyze(text, focuses, NAME)
    if "security" not in focuses:
        return findings, False
    line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    for m in RAW_START_RE.finditer(text):
        cast = "MarkupString)" in m.group(0).replace(" ", "")
        arg = _arg_after(text, m.end(), cast).strip()
        if not arg or SAFE_ARG_RE.match(arg) or MONEY_ARG_RE.match(arg):
            continue
        line = next(i for i in range(len(line_starts) - 1, -1, -1) if line_starts[i] <= m.start()) + 1
        from_request = bool(REQUEST_RE.search(arg))
        sink = "Html.Raw" if "Html.Raw" in m.group(0) else "MarkupString"
        f = make_finding(
            "XSS_RAW_HTML", line, severity="high" if from_request else "low",
            confidence=1.0 if from_request else 0.5,
            source=(f"request data '{arg[:60]}'" if from_request else f"view data '{arg[:60]}'"),
            guard=f"{sink} bypasses Razor's automatic HTML encoding",
            sink=f"HTML output ({sink})",
            reason=("Raw output of request data runs attacker markup in every viewer's browser." if from_request else
                    "Raw output of model/view data is stored XSS if that data ever contains user input; make sure it "
                    "is trusted or sanitized (e.g. HtmlSanitizer) before rendering it raw."),
        )
        f["module"] = "razor-security"
        findings.append(f)
    return findings, False
