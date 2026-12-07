"""Code snippets for cross-layer hops: the exact line +-ctx, read from the working tree at query time (always fresh).
Format (model-oriented): a region header `F2 163-169`, then `>166| code` (target line) / ` 165| code`. Indentation trimmed, long lines cut,
blank runs collapsed. One region per distinct location (overlapping/adjacent windows merge). Under the token budget: heuristic hops go last and drop first."""
from __future__ import annotations

import re

from . import fmt

MAXW = 160


def _lines(root, path, cache):
    if path not in cache:
        try:
            cache[path] = (root / path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[path] = []
    return cache[path]


def _window(L, line, ctx):
    lo, hi = max(1, line - ctx), min(len(L), line + ctx)
    return (lo, hi) if lo <= hi else None


def _render_region(L, lo, hi, targets):
    rows = [(n, L[n - 1].replace("\t", "  ").rstrip()) for n in range(lo, hi + 1)]
    ind = min((len(t) - len(t.lstrip()) for _, t in rows if t.strip()), default=0)
    out, blank = [], False
    for n, t in rows:
        t = t[ind:]
        if not t.strip():
            if blank or not out:
                continue
            blank = True
            continue
        if blank:
            out.append(None)      # one collapsed blank: shown as a gap marker only when it separates code
            blank = False
        t = t if len(t) <= MAXW else t[:MAXW - 3] + "..."
        out.append(f"{'>' if n in targets else ' '}{n}| {t}")
    return [x for x in out if x is not None]


def build(root, locs, ctx, budget, fid_of):
    """locs: [(path, line, heuristic)] in rank order. -> (lines, n_omitted, tokens_used). fid_of(path) -> legend label or path."""
    cache: dict = {}
    seen, picked, used, omitted = set(), [], 0, 0
    order = sorted(range(len(locs)), key=lambda i: (locs[i][2], i))      # exact hops first, stable
    for i in order:
        path, line, heur = locs[i]
        if (path, line) in seen:
            continue
        seen.add((path, line))
        L = _lines(root, path, cache)
        w = _window(L, line, ctx) if L else None
        if w is None:
            continue
        cost = fmt.tokens("\n".join(_render_region(L, w[0], w[1], {line}))) + 4
        if used + cost + 8 > budget:
            omitted += 1
            continue
        used += cost
        picked.append((path, line, w))
    by: dict = {}
    for path, line, w in picked:
        by.setdefault(path, []).append((w[0], w[1], line))
    out = []
    for path, regs in by.items():
        regs.sort()
        merged = []
        for lo, hi, ln in regs:
            if merged and lo <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], hi)
                merged[-1][2].add(ln)
            else:
                merged.append([lo, hi, {ln}])
        L = _lines(root, path, cache)
        for lo, hi, tg in merged:
            out.append(f"{fid_of(path)} {lo}-{hi}")
            out += _render_region(L, lo, hi, tg)
    if omitted:
        out.append(f"+{omitted} snippets omitted (--max-tokens {max(budget * 2, 1600)} or --ctx 0)")
    return out, omitted, used + (fmt.tokens(out[-1]) + 1 if omitted else 0)


def render_with_snippets(g, a, items, style, **kw):
    """fmt.render + snippets for the shown items' `locs`, all under a.max_tokens."""
    ctx = getattr(a, "ctx", 0) or 0
    if ctx <= 0 or not any(it.get("locs") for it in items):
        return fmt.render(items, style, a.max_tokens, **kw)
    first = fmt.render(items, style, int(a.max_tokens * 0.6), **kw)
    n = fmt.render.last_n
    locs = [loc for it in items[:max(n, 1)] for loc in it.get("locs", [])]
    left = a.max_tokens - fmt.tokens(first)
    lines, omitted, used = build(g.root, locs, ctx, left, lambda p: "@@" + p)
    main = fmt.render(items, style, a.max_tokens - used - 1, **kw)
    legend = {p: f"F{k}" for k, p in ((m.group(1), m.group(2)) for m in re.finditer(r"^F(\d+)=(.+)$", main, re.M))}
    lines = [re.sub(r"^@@(.+?) (\d+-\d+)$", lambda m: f"{legend.get(m.group(1), m.group(1))} {m.group(2)}", l) for l in lines]
    text = main + "\n" + "\n".join(lines) if lines else main
    while fmt.tokens(text) > a.max_tokens and lines:    # safety: the legend may have grown
        lines.pop()
        text = main + "\n" + "\n".join(lines) if lines else main
    return text
