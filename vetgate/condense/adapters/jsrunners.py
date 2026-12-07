"""JavaScript/TypeScript test runners: jest, vitest, mocha (spec reporter)."""
from __future__ import annotations

import re

from ..model import Issue, Parsed, is_lib, relpath

NAME = "js-test"
ALIASES = ("jest", "vitest", "mocha")

FRAME = re.compile(r"^\s*(?:at |❯ )(?:(?P<fn>[^\s(]+(?: [^\s(]+)*) )?\(?(?P<f>(?:[A-Za-z]:)?[^\s():]+?\.\w+):(?P<l>\d+)(?::(?P<c>\d+))?\)?\s*$")
GUTTER = re.compile(r"^\s*(?P<mark>>)?\s*(?P<n>\d+)\s*\|\s?(?P<code>.*)$")
CARET = re.compile(r"^\s*\|\s*\^+\s*$")


def match(words):
    for w in words:
        if w in ("jest", "vitest", "mocha"):
            return 3
    if "test" in words[1:2] and words[0] in ("npm", "pnpm", "yarn", "bun"):
        return 1
    return 0


def sniff(text):
    if re.search(r"^Tests:\s+.*\btotal\b", text, re.M) and "Test Suites:" in text:
        return 4
    if re.search(r"^\s*Test Files\s+\d+", text, re.M) and re.search(r"^\s*Tests\s+\d+", text, re.M):
        return 4
    if re.search(r"^\s+\d+ (passing|failing)\b", text, re.M):
        return 4
    return 0


def _frames(lines):
    out = []
    for ln in lines:
        m = FRAME.match(ln)
        if m:
            out.append((m["fn"] or "", m["f"], int(m["l"]), int(m["c"] or 0)))
    return out


def _fmt_frames(fr):
    keep = [f for f in fr if not is_lib(f[1])]
    return [f"{relpath(f[1])}:{f[2]}" + (f":{f[3]}" if f[3] else "") + (f" {f[0]}" if f[0] else "") for f in keep]


def _failing_line(lines):
    """The source line the code frame points at: jest marks it with '>', vitest has a caret line under it."""
    last = ""
    for ln in lines:
        g = GUTTER.match(ln)
        if g:
            if g["mark"]:
                return g["code"].strip()
            last = g["code"].strip()
        elif CARET.match(ln) and last:
            return last
    return ""


def _issue_from(name, kind, file, body_msg, frames_raw, src):
    i = Issue(kind=kind, name=name, file=file, msg=[m for m in body_msg])
    fr = _fmt_frames(frames_raw)
    keepf = [f for f in frames_raw if not is_lib(f[1])]
    if keepf:
        # location: first frame that lives in the failing test file, else the first user frame
        pick = next((f for f in keepf if file and relpath(f[1]) == file), keepf[0])
        i.file, i.line = relpath(pick[1]), pick[2]
        i.col = pick[3]
        here = f"{i.file}:{i.line}" + (f":{i.col}" if i.col else "")
        i.frames = [f for f in fr if not f.startswith(here)]
    if src:
        i.frames.append(f"> {src}")
    return i


# ---------------------------------------------------------------- jest
def parse_jest(text):
    lines = text.split("\n")
    cur_file = ""
    fails, notes = [], []
    n = len(lines)
    i = 0
    while i < n:
        ln = lines[i]
        m = re.match(r"^\s*(FAIL|PASS)\s+(?:\S+\s+)?(\S+\.\w+)\s*(\(.*\))?$", ln)
        if m:
            cur_file = relpath(m.group(2))
            i += 1
            continue
        if ln.startswith("  ● "):
            title = ln[4:].strip()
            j = i + 1
            while j < n and not lines[j].startswith("  ● ") and not re.match(r"^(PASS|FAIL|Test Suites:|Summary of all)", lines[j]) and not re.match(r"^\s*(PASS|FAIL)\s", lines[j]):
                j += 1
            body = lines[i + 1:j]
            if title == "Console":
                txt = [b.strip() for b in body if b.strip() and not b.strip().startswith("at ") and b.strip() not in ("console.log", "console.warn", "console.error", "console.info")]
                for t in txt[:3]:
                    notes.append(f"[console] {cur_file}: {t}")
                i = j
                continue
            msg, frames_body, in_frame = [], [], False
            for b in body:
                if GUTTER.match(b) or CARET.match(b):
                    in_frame = True
                    continue
                if re.match(r"^\s+at ", b):
                    frames_body.append(b)
                    continue
                if in_frame and not b.strip():
                    in_frame = False
                    continue
                if b.strip() or (msg and msg[-1].strip()):
                    msg.append(b.rstrip())
            while msg and not msg[-1].strip():
                msg.pop()
            ind = min((len(x) - len(x.lstrip()) for x in msg if x.strip()), default=0)
            msg = [x[ind:] for x in msg]
            msg = [x for k, x in enumerate(msg) if x.strip() or (0 < k < len(msg) - 1 and False)]
            src = _failing_line(body)
            kind = "error" if title.startswith("Test suite failed to run") else "fail"
            name = "(suite failed to run)" if kind == "error" else title.replace(" › ", " > ")
            iss = _issue_from(name, kind, cur_file, msg, _frames(frames_body), src)
            if kind == "error" and not iss.line:
                # ts-jest compile error: `file:line:col - error TSxxxx: msg`
                for x in msg:
                    mm = re.match(r"^(\S+?):(\d+):(\d+) - error (TS\d+): (.*)$", x)
                    if mm:
                        iss.file, iss.line, iss.col = relpath(mm[1]), int(mm[2]), int(mm[3])
                        iss.code = mm[4]
                        iss.msg = [mm[5]] + [y for y in msg if y is not x and y.strip() and not re.match(r"^\s*\d+ |^\s*~+\s*$", y)]
                        break
            fails.append(iss)
            i = j
            continue
        i += 1
    counts = ""
    t = re.search(r"^Tests:\s+(.*)$", text, re.M)
    s = re.search(r"^Test Suites:\s+(.*)$", text, re.M)
    if t:
        counts = t.group(1).strip()
        if s and "failed" in s.group(1):
            counts += "; suites " + s.group(1).strip()
    return Parsed(tool="jest", counts=counts, failures=fails, notes=notes[:5])


# ---------------------------------------------------------------- vitest
def parse_vitest(text):
    lines = text.split("\n")
    n = len(lines)
    fails, notes = [], []
    i = 0
    sep = re.compile(r"^\s*⎯{3,}(?:\[\d+/\d+\]⎯)?\s*$|^\s*⎯{3,}.*⎯{3,}\s*$")
    while i < n:
        ln = lines[i]
        m = re.match(r"^\s*FAIL\s+(?P<rest>.+)$", ln)
        if m:
            rest = m["rest"].strip()
            j = i + 1
            while j < n and not sep.match(lines[j]):
                j += 1
            body = lines[i + 1:j]
            parts = [p.strip() for p in rest.split(" > ")]
            file = relpath(parts[0].split(" [")[0])
            name = " > ".join(parts[1:]) if len(parts) > 1 else "(suite failed to load)"
            kind = "fail" if len(parts) > 1 else "error"
            msg, fr_lines = [], []
            started = False
            for b in body:
                if GUTTER.match(b) or CARET.match(b):
                    continue
                if re.match(r"^\s*❯ ", b) or re.match(r"^\s+at ", b):
                    fr_lines.append(b)
                    continue
                if b.strip():
                    msg.append(b.strip() if not started else b.rstrip())
                    started = True
                elif started and msg and msg[-1].strip():
                    msg.append("")
            while msg and not msg[-1].strip():
                msg.pop()
            # collapse the legend lines
            if "- Expected" in msg and "+ Received" in msg:
                a = msg.index("- Expected")
                msg = msg[:a] + ["(diff: - expected, + received)"] + [x for x in msg[a + 1:] if x != "+ Received"]
            msg = _squeeze(msg)
            iss = _issue_from(name, kind, file, msg, _frames(fr_lines), _failing_line(body))
            fails.append(iss)
            i = j
            continue
        mo = re.match(r"^stdout \| (.+)$", ln.strip())
        if mo:
            j = i + 1
            out = []
            while j < n and lines[j].strip():
                out.append(lines[j].strip())
                j += 1
            for o in out[:2]:
                notes.append(f"[stdout] {mo.group(1)}: {o}")
            i = j
            continue
        i += 1
    tf = re.search(r"^\s*Test Files\s+(.*)$", text, re.M)
    ts = re.search(r"^\s*Tests\s+(.*)$", text, re.M)
    counts = ""
    if ts:
        counts = re.sub(r"\s*\|\s*", ", ", ts.group(1).strip())
    if tf and "failed" in tf.group(1):
        counts += "; files " + re.sub(r"\s*\|\s*", ", ", tf.group(1).strip())
    return Parsed(tool="vitest", counts=counts, failures=fails, notes=notes[:5])


def _squeeze(msg):
    out = []
    for x in msg:
        if not x.strip() and (not out or not out[-1].strip()):
            continue
        out.append(x)
    return [x for x in out if x.strip()]


# ---------------------------------------------------------------- mocha
def parse_mocha(text):
    lines = text.split("\n")
    n = len(lines)
    fails = []
    start = next((k for k, l in enumerate(lines) if re.match(r"^\s+\d+ failing\s*$", l)), None)
    if start is None:
        return Parsed(tool="mocha", counts=_mocha_counts(text), failures=[])
    k = start + 1
    blocks = []
    while k < n:
        m = re.match(r"^\s{2}(\d+)\) (.*)$", lines[k])
        if m:
            blocks.append([m.group(2).strip(), []])
        elif blocks:
            blocks[-1][1].append(lines[k])
        k += 1
    for head, body in blocks:
        title = [head]
        idx = 0
        while idx < len(body):
            b = body[idx]
            idx += 1
            if b.strip().endswith(":") and b.startswith("       "):
                title.append(b.strip()[:-1])
                break
            if not b.strip():
                continue
            if b.startswith("       ") and not b.strip().endswith(":") and len(title) == 1:
                title.append(b.strip())
                continue
            idx -= 1
            break
        rest = body[idx:]
        msg, frames_ = [], []
        for b in rest:
            if re.match(r"^\s+at ", b):
                frames_.append(b)
            elif b.strip():
                msg.append(b.strip() if not msg else b.rstrip())
        # a 'title' line that holds the error (no trailing colon) belongs to the message
        if len(title) == 2 and re.match(r"^[A-Za-z]*(Error|Exception)\b", title[1]):
            msg.insert(0, title.pop())
        while msg and not msg[-1].strip():
            msg.pop()
        ind = min((len(x) - len(x.lstrip()) for x in msg[1:] if x.strip()), default=0)
        msg = [msg[0]] + [x[min(ind, 6):] if x.strip() else "" for x in msg[1:]] if msg else []
        iss = _issue_from(" > ".join(title), "fail", "", _squeeze(msg), _frames(frames_), "")
        fails.append(iss)
    return Parsed(tool="mocha", counts=_mocha_counts(text), failures=fails)


def _mocha_counts(text):
    c = []
    for k in ("failing", "passing", "pending"):
        m = re.search(rf"^\s+(\d+) {k}\b", text, re.M)
        if m:
            c.append(f"{m.group(1)} {k.replace('failing', 'failed').replace('passing', 'passed')}")
    return ", ".join(c)


def parse(text, code):
    if re.search(r"^\s*Test Files\s+\d+", text, re.M) or "RUN  v" in text or re.search(r"^\s*FAIL\s+.*>", text, re.M):
        return parse_vitest(text)
    if re.search(r"^Test Suites:", text, re.M) or re.search(r"^\s{2}● ", text, re.M):
        return parse_jest(text)
    if re.search(r"^\s+\d+ (passing|failing)\b", text, re.M):
        return parse_mocha(text)
    return None
