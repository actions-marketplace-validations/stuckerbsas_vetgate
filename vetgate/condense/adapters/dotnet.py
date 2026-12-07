"""dotnet test (VSTest), dotnet build / msbuild / dotnet publish|restore|run compile output."""
from __future__ import annotations

import re

from ..model import Issue, Parsed, relpath

NAME = "dotnet"

MSB = re.compile(
    r"^(?:(?P<file>.+?)\((?P<l>\d+)(?:,(?P<c>\d+))?(?:,\d+(?:,\d+)?)?\)|(?P<file2>[^\s(][^:]*?) ?|(?P<tool>[A-Za-z]+) )"
    r": (?P<sev>error|warning) (?P<code>[A-Za-z]+\d+): (?P<msg>.*?)(?: \[(?P<proj>[^\]]+)\])?$")
MSB2 = re.compile(r"^(?P<file>.+?)\((?P<l>\d+)(?:,(?P<c>\d+))?(?:,\d+(?:,\d+)?)?\): (?P<sev>error|warning) (?P<code>[A-Za-z]+\d+): (?P<msg>.*?)(?: \[(?P<proj>[^\]]+)\])?$")
MSB3 = re.compile(r"^(?P<file>.+?) ?: (?P<sev>error|warning) (?P<code>[A-Za-z]+\d+): (?P<msg>.*?)(?: \[(?P<proj>[^\]]+)\])?$")
TEST_HEAD = re.compile(r"^  (?P<st>Failed|Skipped) (?P<n>\S.*?)(?: \[(?P<t>[^\]]*)\])?$")
SUMMARY = re.compile(r"^(?P<res>Passed|Failed)!\s+- (?P<body>.*?)(?: - (?P<asm>\S+\.dll) \((?P<fw>[^)]*)\))?$")
FRAME = re.compile(r"^\s*at (?P<m>.+?)(?: in (?P<f>.+?):line (?P<l>\d+))?$")
XUNIT_LINE = re.compile(r"^\[xUnit\.net [\d:.]+\]")


def match(words):
    if "dotnet" in words:
        for w in words[1:]:
            if w in ("test", "build", "publish", "run", "restore", "pack", "msbuild", "vstest"):
                return 3
        return 1
    if "msbuild" in words or "xbuild" in words:
        return 3
    return 0


def sniff(text):
    s = 0
    if re.search(r"^(Passed|Failed)!\s+- Failed:", text, re.M) or "Test run for " in text and ".dll" in text:
        s += 3
    if re.search(r"\b(error|warning) (CS|MSB|NU|CA|NETSDK|IDE|SYSLIB|FS|BC)\d+", text):
        s += 2
    if "Build succeeded." in text or "Build FAILED." in text:
        s += 2
    return s


def _compact_frame(m, f, l):
    meth = re.sub(r"\(.*\)$", "", m)
    return f"{relpath(f)}:{l} {meth}"


def parse_msbuild(lines, seen_e, seen_w):
    errs, warns = [], []
    for ln in lines:
        m = MSB2.match(ln) or MSB3.match(ln)
        if not m:
            continue
        g = m.groupdict()
        f = relpath(g["file"]) if g.get("file") and not re.match(r"^[A-Z]{2,}$", g["file"].strip()) else ""
        i = Issue(kind="warn" if g["sev"] == "warning" else "fail", file=f, line=int(g.get("l") or 0), col=int(g.get("c") or 0),
                  code=g["code"], msg=[g["msg"].strip()], project=relpath(g["proj"]) if g.get("proj") else "")
        key = (i.file, i.line, i.col, i.code, i.msg[0], i.project)
        if i.kind == "warn":
            if key not in seen_w:
                seen_w.add(key)
                warns.append(i)
        elif key not in seen_e:
            seen_e.add(key)
            errs.append(i)
    return errs, warns


def parse(text, code):
    lines = text.split("\n")
    seen_e, seen_w = set(), set()
    errs, warns = parse_msbuild(lines, seen_e, seen_w)
    failures, skipped = [], 0
    n = len(lines)
    i = 0
    summaries = []
    while i < n:
        ln = lines[i]
        s = SUMMARY.match(ln)
        if s:
            summaries.append(s)
        m = TEST_HEAD.match(ln)
        if m and m["st"] == "Skipped":
            skipped += 1
        if m and m["st"] == "Failed":
            iss = Issue(kind="fail", name=m["n"])
            msg, stack, out = [], [], []
            mode = None
            j = i + 1
            while j < n:
                l2 = lines[j]
                if TEST_HEAD.match(l2) or XUNIT_LINE.match(l2) or SUMMARY.match(l2) or l2.startswith("Test Run ") or l2.startswith("Results File"):
                    break
                st = l2.strip()
                if st == "Error Message:":
                    mode = "m"
                elif st == "Stack Trace:":
                    mode = "s"
                elif st in ("Standard Output Messages:", "Standard Output:"):
                    mode = "o"
                elif st.startswith("Standard Error") or st.startswith("Attachments:"):
                    mode = "x"
                elif mode == "m":
                    msg.append(l2.rstrip())
                elif mode == "s":
                    stack.append(l2)
                elif mode == "o":
                    out.append(l2.rstrip())
                j += 1
            while msg and not msg[-1].strip():
                msg.pop()
            iss.msg = [x.strip() if k == 0 else x.rstrip() for k, x in enumerate(msg)]
            # keep only frames with source info; if none, keep the first frame verbatim
            fr = [FRAME.match(x) for x in stack]
            fr = [f for f in fr if f]
            with_src = [f for f in fr if f["f"]]
            if with_src:
                last = with_src[-1]
                iss.file, iss.line = relpath(last["f"]), int(last["l"])
                iss.frames = [_compact_frame(f["m"], f["f"], f["l"]) for f in with_src[:-1]]
                if len(with_src) == 1 and False:
                    pass
            elif fr:
                iss.frames = [fr[0]["m"].strip()]
            if out:
                o = [x.strip() for x in out if x.strip()]
                iss.msg += [f"[stdout] {x}" for x in o[:5]]
                if len(o) > 5:
                    iss.msg.append(f"[stdout] +{len(o) - 5} more lines in full log")
            failures.append(iss)
            i = j
            continue
        i += 1
    tool = "dotnet"
    counts = ""
    if summaries:
        tool = "dotnet-test"
        tot = {}
        for s in summaries:
            for k, v in re.findall(r"(\w+):\s*(\d+)", s["body"]):
                if k != "Duration":
                    tot[k] = tot.get(k, 0) + int(v)
        parts = [f"{tot[k]} {k.lower()}" for k in ("Failed", "Passed", "Skipped") if tot.get(k)]
        counts = ", ".join(parts) + (f" of {tot['Total']}" if "Total" in tot else "")
        if errs:
            counts += f", {len(errs)} build errors"
    else:
        ne = len(errs)
        tool = "dotnet-build"
        m = re.search(r"^\s*(\d+) Error\(s\)", text, re.M)
        if ne:
            counts = f"{ne} errors"
        elif "Build succeeded." in text or (m and m.group(1) == "0"):
            counts = "build ok"
    if not summaries and not errs and not warns and "Build succeeded." not in text and "Build FAILED." not in text:
        return None
    notes = []
    if summaries and not failures and code != 0 and not errs:
        notes.append("test run reported failure but no failed test parsed: see full log")
    ok = None
    if summaries and any(s["res"] == "Failed" for s in summaries):
        ok = False
    if failures or errs:
        ok = False
    return Parsed(tool=tool, counts=counts, failures=errs + failures, warnings=warns, notes=notes, ok=ok)
