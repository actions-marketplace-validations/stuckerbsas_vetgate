"""ESLint stylish formatter (default)."""
from __future__ import annotations

import re

from ..model import Issue, Parsed, relpath

NAME = "eslint"
ROW = re.compile(r"^\s+(?P<l>\d+):(?P<c>\d+)\s+(?P<sev>error|warning)\s+(?P<m>.*?)\s{2,}(?P<rule>[@\w/.-]+)\s*$")
ROW_NORULE = re.compile(r"^\s+(?P<l>\d+):(?P<c>\d+)\s+(?P<sev>error|warning)\s+(?P<m>.+?)\s*$")
TOTAL = re.compile(r"^✖ (\d+) problems? \((\d+) errors?, (\d+) warnings?\)")


def match(words):
    return 3 if "eslint" in words else 0


def sniff(text):
    return 3 if TOTAL.search(text) or re.search(r"^\s+\d+:\d+\s+(error|warning)\s+.+\s{2,}\S+$", text, re.M) else 0


def parse(text, code):
    cur = ""
    errs, warns = [], []
    for ln in text.split("\n"):
        if ln and not ln.startswith(" ") and not ln.startswith("✖") and re.search(r"[\\/]|\.\w+$", ln) and not ln.startswith("  "):
            cur = relpath(ln)
            continue
        m = ROW.match(ln) or ROW_NORULE.match(ln)
        if m and cur:
            d = m.groupdict()
            i = Issue(kind="fail" if d["sev"] == "error" else "warn", file=cur, line=int(d["l"]), col=int(d["c"]),
                      code=d.get("rule") or "", msg=[d["m"].strip()])
            (errs if d["sev"] == "error" else warns).append(i)
    t = TOTAL.search(text)
    if not errs and not warns and not t:
        return None
    counts = f"{len(errs)} errors, {len(warns)} warnings"
    return Parsed(tool="eslint", counts=counts, failures=errs, warnings=warns)
