"""HTML / Vue / Svelte templates: accessibility (IMG_NO_ALT, CLICK_NO_KEYBOARD) and loaded scripts (SCRIPT_NO_SRI)."""
from pathlib import Path

from ...markup import analyze as markup_analyze

NAME = "html"
EXTENSIONS = {".html", ".htm", ".vue", ".svelte"}
FOCUSES = {"security": "html-security", "practices": "html-practices"}


def is_test_file(path: Path) -> bool:
    return any(p.lower() in {"test", "tests", "__tests__", "spec", "e2e"} for p in path.parts)


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    findings = markup_analyze(source.decode("utf-8", errors="ignore"), focuses, NAME)
    for f in findings:
        f.setdefault("language", NAME)
    return findings, False
