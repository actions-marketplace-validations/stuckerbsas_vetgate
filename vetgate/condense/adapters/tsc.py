"""TypeScript compiler (`tsc`, `tsc --noEmit`, `vue-tsc`, `tsc --pretty false`)."""
from __future__ import annotations

import re

from ..model import Issue, Parsed, relpath

NAME = "tsc"
LINE = re.compile(r"^(?P<f>.+?)\((?P<l>\d+),(?P<c>\d+)\): (?P<sev>error|warning) (?P<code>TS\d+): (?P<m>.*)$")
PRETTY = re.compile(r"^(?P<f>[^\s].*?):(?P<l>\d+):(?P<c>\d+) - (?P<sev>error|warning) (?P<code>TS\d+): (?P<m>.*)$")
GLOBAL = re.compile(r"^(?P<sev>error) (?P<code>TS\d+): (?P<m>.*)$")


def match(words):
    return 3 if any(w in ("tsc", "vue-tsc") for w in words) else 0


def sniff(text):
    return 3 if re.search(r"\berror TS\d{3,5}:", text) else 0


def parse(text, code):
    lines = text.split("\n")
    out, seen = [], set()
    last = None
    for ln in lines:
        m = LINE.match(ln) or PRETTY.match(ln)
        g = GLOBAL.match(ln) if not m else None
        if m or g:
            d = (m or g).groupdict()
            i = Issue(kind="fail", file=relpath(d.get("f") or ""), line=int(d.get("l") or 0), col=int(d.get("c") or 0),
                      code=d["code"], msg=[d["m"].strip()])
            key = (i.file, i.line, i.col, i.code, i.msg[0])
            if key in seen:
                last = None
                continue
            seen.add(key)
            out.append(i)
            last = i
        elif last is not None and ln.startswith("  ") and ln.strip():
            last.msg.append(ln.strip())          # continuation of a multi-line message
        else:
            last = None if not ln.startswith(" ") else last
    summ = re.search(r"Found (\d+) errors? in (\d+) files?|Found (\d+) errors?", text)
    counts = f"{len(out)} errors" if out else ""
    if summ and summ.group(2):
        counts += f" in {summ.group(2)} files"
    if not out and not summ:
        return None
    return Parsed(tool="tsc", counts=counts, failures=out)
