"""Model-oriented rendering: header line, failures grouped by file, warnings summarised, hard token budget."""
from __future__ import annotations

import re
from collections import Counter, OrderedDict

from .model import Issue, Parsed, tokens

WARN_LIST_MAX = 5      # warnings are listed only when there are this few
MSG_LINE_MAX = 300     # per-line clip (chars); clipped lines are marked
LEVELS = (0, 1, 2)     # 0 = location+name only, 1 = + first message line + top frame, 2 = everything kept


def _clip(s: str, n: int = MSG_LINE_MAX) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def _head(i: Issue, with_file: bool) -> str:
    bits = []
    if i.code:
        bits.append(i.code)
    if i.name:
        bits.append(i.name)
    pos = f"L{i.line}" + (f":{i.col}" if i.col else "") if i.line else ""
    pre = " ".join(b for b in (pos, *bits) if b)
    if with_file and i.file:
        pre = f"{i.loc()} {' '.join(bits)}".strip()
    return pre


def render_issue(i: Issue, level: int, with_file: bool = False) -> list:
    out = [_clip(_head(i, with_file), 400)]
    if level == 0:
        return out
    msg = i.msg if level == 2 else i.msg[:1]
    if i.msg and not i.name and level >= 1 and msg:
        # compile-style: message on the head line
        out[0] = _clip(f"{out[0]} {msg[0].strip()}", 400)
        msg = msg[1:]
    out += ["    " + _clip(m) for m in msg]
    frames = i.frames if level == 2 else i.frames[-1:]
    here = f"{i.file}:{i.line}" if i.file and i.line else None
    for f in frames:
        if here and f.startswith(here + " ") or f == here:
            rest = f[len(here):].strip()
            if rest:
                out.append("    " + _clip(rest))
        elif f.startswith("> "):
            out.append("    " + _clip(f))
        else:
            out.append("    @ " + _clip(f))
    return out


ALSO_MAX = 40


def _also(grp: list) -> str:
    """Other places of a merged issue, grouped by file: `a.ts:3,9; b.ts:4`. Never silently clipped."""
    by: OrderedDict = OrderedDict()
    n = 0
    for g in grp:
        if n >= ALSO_MAX:
            break
        if g.file:
            by.setdefault(g.file, []).append(str(g.line) if g.line else "?")
        else:
            by.setdefault(g.name, [])
        n += 1
    txt = "; ".join(f"{f}:{','.join(ls)}" if ls else f for f, ls in by.items())
    if len(grp) > n:
        txt += f"; +{len(grp) - n} more in full log"
    return txt


def _group(issues: list) -> "OrderedDict[str, list]":
    g: OrderedDict = OrderedDict()
    for i in issues:
        g.setdefault(i.file or "(no file)", []).append(i)
    return g


def _dedupe(issues: list) -> list:
    """Same code+message at several places -> one entry listing the places."""
    groups: OrderedDict = OrderedDict()
    for i in issues:
        key = (i.kind, i.code, i.name, tuple(i.msg), tuple(i.frames))
        groups.setdefault(key, []).append(i)
    out = []
    for g in groups.values():
        if len(g) >= 3:
            out.append(g)
        else:
            out += [[x] for x in g]   # two copies stay in place so the output keeps its file grouping
    out.sort(key=lambda g: (0 if g[0].kind != "warn" else 1))
    return out


def warn_summary(warnings: list) -> list:
    if not warnings:
        return []
    uniq = {(w.file, w.line, w.col, w.code, tuple(w.msg)) for w in warnings}
    n = len(uniq)
    if n <= WARN_LIST_MAX:
        out = [f"warnings: {n}"]
        seen = set()
        for w in warnings:
            k = (w.file, w.line, w.col, w.code, tuple(w.msg))
            if k in seen:
                continue
            seen.add(k)
            out.append("  " + " ".join(x for x in (w.loc(), w.code, (w.msg[0].strip() if w.msg else "")) if x))
        return [_clip(o, 400) for o in out]
    seen: dict = {}
    for w in warnings:
        k = (w.file, w.line, w.col, w.code, tuple(w.msg))
        seen.setdefault(k, w)
    c = Counter((w.code or (w.msg[0][:40] if w.msg else "?")) for w in seen.values())
    top = ", ".join(f"{k} x{v}" for k, v in c.most_common(5))
    more = f", +{len(c) - 5} other codes" if len(c) > 5 else ""
    return [f"warnings: {n} ({top}{more}) not listed, see full log"]



_NORM = [(re.compile(r"[A-Za-z]:[\\/][^\s'\"]+"), "<path>"), (re.compile(r"'[^']*'|\"[^\"]*\""), "<q>"), (re.compile(r"\d+"), "#")]


_QUOTED = re.compile(r"'[^']{1,40}'")


def _sig(i: Issue) -> tuple:
    first = i.msg[0] if i.msg else i.name
    for rx, rep in _NORM:
        first = rx.sub(rep, first)
    return (i.kind, i.code, first[:200])


def _clusters(entries: list) -> list:
    """Root-cause clusters of failures (same normalised first message line); biggest first."""
    d: OrderedDict = OrderedDict()
    for grp in entries:
        d.setdefault(_sig(grp[0]), []).extend(grp)
    return sorted(d.values(), key=lambda g: -len(g))


def _cluster_lines(g: list, level: int) -> list:
    first = g[0]
    msg0 = (first.msg[0].strip() if first.msg else first.name)
    files = {x.file for x in g if x.file}
    head = f"x{len(g)}" + (f" in {len(files)} files" if len(files) > 1 else "") + (f" {first.code}" if first.code else "") + f" {msg0}"
    if len({tuple(x.msg) for x in g}) > 1:
        head += " [details differ per member; first shown]"
    out = [_clip(head, 400)]
    vals = Counter()
    for x in g:
        m = _QUOTED.search(x.msg[0]) if x.msg else None
        if m:
            vals[m.group(0)] += 1
    if len(vals) > 1:
        top = ", ".join(f"{k} x{v}" if v > 1 else k for k, v in vals.most_common(10 if level else 5))
        out.append(f"    values: {top}" + (f", +{len(vals) - (10 if level else 5)} more" if len(vals) > (10 if level else 5) else ""))
    n_ex = 1 if level == 0 else 3
    for x in g[:n_ex]:
        out.append("    e.g. " + _clip(" ".join(b for b in (x.loc(), x.name) if b), 300))
    if level >= 2:
        rest = render_issue(first, 2)[1:]
        out += [r for r in rest if r.strip() != msg0][:8]
    return out


def render(parsed: Parsed, exit_code: int, full_path: str, max_tokens: int, elapsed: float | None = None) -> str:
    ok = (exit_code == 0) if parsed.ok is None else (parsed.ok and exit_code == 0)
    counts = parsed.counts
    head = f"exit={exit_code} {'ok' if ok else 'FAIL'} {parsed.tool}"
    if counts:
        head += f" {counts}"
    if elapsed is not None:
        head += f" {elapsed:.1f}s"
    head += f" full={full_path}"
    budget = max_tokens - tokens(head) - 12
    tail_lines = warn_summary(parsed.warnings) + [_clip(n, 400) for n in parsed.notes]
    budget -= tokens("\n".join(tail_lines))

    entries = _dedupe(parsed.failures)           # list of lists of Issue (identical ones merged)
    levels = [0] * len(entries)

    def cost(idx: int, lvl: int) -> int:
        grp = entries[idx]
        first = grp[0]
        lines = render_issue(first, lvl, with_file=True)
        extra = ""
        if len(grp) > 1:
            extra = " also: " + _also(grp[1:])
        return tokens("\n".join(lines) + extra) + 1

    need1 = sum(cost(k, 1) + 2 for k in range(len(entries)))
    cl = _clusters(entries) if len(entries) > 6 and need1 > budget else None
    if cl is not None and len(cl) <= 0.7 * len(entries):
        lv = [0] * len(cl)
        ccost = lambda k, l: tokens(chr(10).join(_cluster_lines(cl[k], l))) + 1
        used, shown = 0, 0
        for k in range(len(cl)):
            if used + ccost(k, 0) > budget:
                break
            used += ccost(k, 0)
            shown += 1
        for target in (1, 2):
            for k in range(shown):
                extra = ccost(k, target) - ccost(k, lv[k])
                if used + extra <= budget:
                    used += extra
                    lv[k] = target
        body = []
        for k in range(shown):
            body += _cluster_lines(cl[k], lv[k])
        hidden = sum(len(c) for c in cl[shown:])
        if hidden:
            body.append(f"+{hidden} more failures in {len(cl) - shown} other causes not shown (budget {max_tokens} tokens): see full log")
        body.insert(0, f"{len(parsed.failures)} failures grouped by cause ({len(cl)} causes, biggest first)")
        return chr(10).join([head] + body + tail_lines)

    shown = 0
    used = 0
    for idx in range(len(entries)):
        c0 = cost(idx, 0) + 2
        if used + c0 > budget:
            break
        used += c0
        shown += 1
    for target in (1, 2):
        for idx in range(shown):
            extra = cost(idx, target) - cost(idx, levels[idx])
            if used + extra <= budget:
                used += extra
                levels[idx] = target
    body: list = []
    last_file = None
    for idx in range(shown):
        grp = entries[idx]
        first = grp[0]
        files = {g.file for g in grp}
        if len(grp) == 1 and first.file:
            if first.file != last_file:
                body.append(first.file)
                last_file = first.file
            lines = render_issue(first, levels[idx])
            body.append("  " + lines[0])
            body += ["  " + x for x in lines[1:]]
        else:
            last_file = None
            lines = render_issue(first, levels[idx], with_file=True)
            body.append(lines[0] + f"  (x{len(grp)})")
            body += lines[1:]
            body.append("    also: " + _also(grp[1:]))
    trimmed = sum(1 for idx in range(shown) if len(render_issue(entries[idx][0], levels[idx])) < len(render_issue(entries[idx][0], 2)))
    if trimmed:
        body.append(f"details trimmed for {trimmed} failures (token budget {max_tokens}): see full log")
    hidden = sum(len(e) for e in entries[shown:])
    if hidden:
        body.append(f"+{hidden} more failures not shown (budget {max_tokens} tokens): see full log")
    out = [head] + body + tail_lines
    return "\n".join(out)
