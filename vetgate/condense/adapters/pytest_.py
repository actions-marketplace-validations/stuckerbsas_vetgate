"""pytest (-q, -v, --tb=long|short|line)."""
from __future__ import annotations

import re

from ..model import Issue, Parsed, is_lib, relpath

NAME = "pytest"
SUMMARY = re.compile(r"^=+ (?P<c>.*?) in (?P<t>[\d.]+s)(?: \([^)]*\))? =+$|^(?P<c2>\d+ (?:failed|passed|error|errors|skipped|xfailed|xpassed|warnings?|deselected)[^=]*?) in (?P<t2>[\d.]+s)(?: \([^)]*\))?$")
BLOCK = re.compile(r"^_{3,} (?P<n>.+?) _{3,}$")
SECTION = re.compile(r"^={3,} (?P<n>.+?) ={3,}$")
MARKER = re.compile(r"^(?P<f>[^\s:<][^:]*?\.\w+):(?P<l>\d+): ?(?P<r>.*)$")
SHORTLINE = re.compile(r"^(?P<k>FAILED|ERROR) (?P<id>\S+?)(?: - (?P<m>.*))?$")
WARNLINE = re.compile(r"^(?P<f>\S[^\s:]*\.\w+):(?P<l>\d+): (?P<c>\w*Warning): ?(?P<m>.*)$")
NOISE_E = ("Use -v to get more diff",)


def match(words):
    if "pytest" in words or "py.test" in words:
        return 3
    return 0


def sniff(text):
    if "test session starts" in text or re.search(r"^=+ .* in [\d.]+s", text, re.M) and "passed" in text:
        return 3
    if re.search(r"^\S+\.py [.FEsx]+\s+\[\s*\d+%\]", text, re.M) or re.search(r"::\w+ (PASSED|FAILED)", text):
        return 2
    return 0


def _frame(f, l, rest, src):
    s = f"{relpath(f)}:{l}"
    if rest.startswith("in "):
        s += " " + rest.strip()
    if src:
        s += "  > " + src
    return s


def _parse_block(title, lines, kind):
    i = Issue(kind=kind, name=title)
    msg, frames, caps = [], [], []
    last_src = ""
    in_cap = False
    for idx, ln in enumerate(lines):
        if ln.startswith("-" * 5) and "Captured" in ln or re.match(r"^-+ Captured .* -+$", ln):
            in_cap = True
            continue
        if in_cap:
            if ln.strip():
                caps.append(ln)
            continue
        if ln.startswith("E") and (len(ln) == 1 or ln[1] == " "):
            t = ln[1:].strip() if len(ln) > 1 else ""
            body = ln[1:]
            body = body[7:] if body.startswith(" " * 7) else body.lstrip()
            if t and t not in NOISE_E:
                msg.append(body.rstrip())
            continue
        if ln.startswith(">"):
            last_src = ln[1:].strip()
            continue
        m = MARKER.match(ln)
        if m and not ln.startswith(" "):
            src = last_src
            if m["r"].startswith("in ") and idx + 1 < len(lines) and lines[idx + 1].startswith("    "):
                src = lines[idx + 1].strip()
            frames.append((m["f"], int(m["l"]), m["r"], src))
            last_src = ""
    # drop library frames except the last
    keep = [fr for k, fr in enumerate(frames) if not is_lib(fr[0]) or k == len(frames) - 1]
    i.frames = [_frame(*fr) for fr in keep]
    i.msg = msg
    if caps:
        i.msg += [f"[captured output] {c.strip()}" for c in caps[:5]]
        if len(caps) > 5:
            i.msg.append(f"[captured output] +{len(caps) - 5} more lines in full log")
    i._frames_raw = frames  # type: ignore[attr-defined]
    return i


def parse(text, code):
    lines = text.split("\n")
    counts, ok_sum = "", None
    sections, cur = [], None
    for ln in lines:
        m = SECTION.match(ln)
        if m:
            cur = [m["n"], []]
            sections.append(cur)
            continue
        s = SUMMARY.match(ln)
        if s:
            counts = (s["c"] or s["c2"] or "").strip()
            if cur is not None and cur[0] == (s["c"] or ""):
                pass
        if cur is not None:
            cur[1].append(ln)
    # the final "=== 6 failed, ... in 0.11s ===" line is parsed as a section too
    final = None
    for n, body in sections:
        mm = re.match(r"^(?P<c>.*?) in [\d.]+s(?: \([^)]*\))?$", n)
        if mm and re.search(r"\b(passed|failed|error|errors|skipped|no tests ran|deselected|warnings?)\b", mm["c"]):
            final = mm["c"]
    if final is None:
        for ln in lines[::-1]:
            m = SUMMARY.match(ln.strip())
            if m:
                final = (m["c"] or m["c2"]).strip()
                break
    if final is None and not any(n.upper().startswith(("FAILURES", "ERRORS")) for n, _ in sections):
        return None
    counts = final or ""
    failures, warnings, notes = [], [], []
    shorts = {}
    for n, body in sections:
        if n.startswith("short test summary"):
            for ln in body:
                m = SHORTLINE.match(ln.rstrip())
                if m:
                    shorts[m["id"]] = (m["k"], m["m"] or "")
    blocks = []
    for n, body in sections:
        if n in ("FAILURES", "ERRORS"):
            cur_b = None
            for ln in body:
                m = BLOCK.match(ln)
                if m and not ln.startswith("_ _"):
                    cur_b = [m["n"], []]
                    blocks.append(cur_b)
                elif cur_b is not None:
                    cur_b[1].append(ln)
        elif n.startswith("warnings summary"):
            for ln in body:
                m = WARNLINE.match(ln.strip())
                if m:
                    warnings.append(Issue(kind="warn", file=relpath(m["f"]), line=int(m["l"]), code=m["c"], msg=[m["m"].strip()]))
        elif n.startswith(("FAILURES", "ERRORS")) is False and n.startswith("!"):
            pass
    for ln in lines:
        if ln.startswith("!!!!") and "Interrupted" in ln or ln.startswith("!!!!") and "stopping after" in ln:
            notes.append(ln.strip("! ").strip())
    used_ids = set()
    for title, body in blocks:
        kind = "fail"
        name = title
        mm = re.match(r"^ERROR (at (setup|teardown) of|collecting) (?P<n>.+)$", title)
        if mm:
            kind = "error"
            name = mm["n"] + (f" ({mm[2]})" if mm[2] else " (collection)")
        i = _parse_block(name, body, kind)
        i.frames = [f for f in i.frames]
        # node id lookup -> test file
        base = re.sub(r"^.* of ", "", title)
        base = re.sub(r"^ERROR collecting ", "", base).replace("\\", "/")
        cand = None
        for nid in shorts:
            nn = nid.replace("::", ".").replace("\\", "/")
            if nn.endswith(base) or nn.endswith("/" + base) or nid.replace("\\", "/") == base or ("::" not in nid and base.endswith(nid.replace("\\", "/"))):
                cand = nid
                break
        if kind == "error" and "collecting" in title:
            i.name = "(collection)"
        fr = i._frames_raw  # type: ignore[attr-defined]
        tfile = relpath(cand.split("::")[0]) if cand else ""
        if cand:
            used_ids.add(cand)
        first_in_test = next((f for f in fr if tfile and relpath(f[0]) == tfile), None)
        pick = first_in_test or (fr[-1] if fr else None)
        if pick:
            i.file = relpath(pick[0]) if not tfile else tfile
            i.line = pick[1] if (first_in_test or not tfile) else pick[1]
        else:
            i.file = tfile
        if not i.msg and cand and shorts[cand][1]:
            i.msg = [shorts[cand][1]]
        if len(i.frames) == 1 and i.frames[0].startswith(f"{i.file}:{i.line}"):
            pass
        failures.append(i)
    for nid, (k, m) in shorts.items():
        if nid not in used_ids:
            f, _, name = nid.partition("::")
            failures.append(Issue(kind="error" if k == "ERROR" else "fail", file=relpath(f), name=name or f, msg=[m] if m else []))
    return Parsed(tool=NAME, counts=counts, failures=failures, warnings=warnings, notes=notes)


