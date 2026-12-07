"""Generic fallback: dedupe, collapse progress/spinners, keep error-ish lines with context, head + tail.
Rule of thumb from the owner: if unsure, keep the line."""
from __future__ import annotations

import re

from .model import tokens

IMPORTANT = re.compile(
    r"\b(error|errors|fail|failed|failure|failures|fatal|panic|exception|traceback|warn|warning|warnings|"
    r"denied|refused|timeout|timed out|cannot|can't|could not|unable|not found|no such|undefined|unexpected|"
    r"invalid|segfault|abort(ed)?|assert(ion)?|stack trace|caused by|npm ERR!)\b|[✗✖×]|"
    r"^\s*at .+\(.+:\d+(:\d+)?\)|^\s*File \".+\", line \d+|\w+\.(cs|py|ts|tsx|js|jsx|go|rs|java|rb|php|c|cpp|h)[(:]\d+",
    re.I)
PROGRESS = re.compile(
    r"^\s*[⠀-⣿|/\\\-]\s*$"                                 # spinner frame only
    r"|^\s*\[?[#=>\-. ]{6,}\]?\s*\d{0,3}%?\s*$"                      # [=====>   ] 45%
    r"|^\s*(\d{1,3}%|\d+/\d+)\s*[\[|▏█▉▊▋▌▍▎]"                      # 45% |███
    r"|^\s*(downloading|fetching|resolving|extracting|unpacking|reify:|idealTree|http fetch|sill |timing )\b.*$"
    r"|^\s*(Restored|Determining projects to restore|All projects are up-to-date for restore)\b.*$", re.I)
TS_STAMP = re.compile(r"^\s*(\[?\d{4}-\d\d-\d\d[T ][\d:.,]+Z?\]?|\d\d:\d\d:\d\d([.,]\d+)?)\s*")


def _norm_key(line: str) -> str:
    return TS_STAMP.sub("", line).strip()


def condense_text(text: str, max_tokens: int, head: int = 6, tail: int = 25, ctx: int = 2, keep_all_under: int = 60) -> list:
    lines = text.split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    # 1. drop progress, collapse blank runs, dedupe repeated lines (consecutive -> "(xN)"; far repeats -> counted on first)
    kept: list = []
    prog = 0
    for ln in lines:
        if PROGRESS.match(ln):
            prog += 1
            continue
        if not ln.strip() and kept and not kept[-1].strip():
            continue
        kept.append(ln)
    counts: dict = {}
    for ln in kept:
        k = _norm_key(ln)
        if k:
            counts[k] = counts.get(k, 0) + 1
    seen: set = set()
    dedup: list = []
    for ln in kept:
        k = _norm_key(ln)
        if k and counts[k] > 2:
            if k in seen:
                continue
            seen.add(k)
            dedup.append(f"{ln} (x{counts[k]})")
        else:
            dedup.append(ln)
    notes = [f"[{prog} progress/spinner lines dropped]"] if prog > 5 else []
    if len(dedup) <= keep_all_under and tokens("\n".join(dedup)) <= max_tokens:
        return dedup + notes
    # 2. head + important lines with context + tail
    n = len(dedup)
    mark = [False] * n
    for i in range(min(head, n)):
        mark[i] = True
    for i in range(max(0, n - tail), n):
        mark[i] = True
    imp = [i for i, ln in enumerate(dedup) if IMPORTANT.search(ln)]
    for i in imp:
        for j in range(max(0, i - ctx), min(n, i + ctx + 1)):
            mark[j] = True

    def build(m):
        out, gap = [], 0
        for i, ln in enumerate(dedup):
            if m[i]:
                if gap:
                    out.append(f"... [{gap} lines omitted]")
                    gap = 0
                out.append(ln)
            else:
                gap += 1
        if gap:
            out.append(f"... [{gap} lines omitted]")
        return out

    out = build(mark)
    if tokens("\n".join(out)) > max_tokens:
        # shrink: context -> 0, then drop the oldest important lines (keep tail intact)
        mark = [False] * n
        for i in range(min(head, n)):
            mark[i] = True
        for i in range(max(0, n - tail), n):
            mark[i] = True
        budget_imp = list(imp)
        out = build(mark)
        for i in budget_imp:
            mark[i] = True
            trial = build(mark)
            if tokens("\n".join(trial)) > max_tokens:
                mark[i] = False
                continue
            out = trial
        out = build(mark)
        if tokens("\n".join(out)) > max_tokens:
            half = max_tokens * 4 // 2
            body = "\n".join(out)
            out = (body[:half] + "\n... [truncated] ...\n" + body[-half:]).split("\n")
    return out + notes
