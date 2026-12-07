"""Glue: pick an adapter, parse, render; fall back to the generic condenser. Never loses the exit code or the log path."""
from __future__ import annotations

import os

from . import generic
from .adapters import pick
from .model import clean, tokens
from .render import render

DEFAULT_MAX_TOKENS = 1200


def _strip_cwd(text: str) -> str:
    cwd = os.getcwd()
    for c in {cwd, cwd.replace("\\", "/")}:
        if len(c) > 3:
            for sep in ("\\", "/"):
                text = text.replace(c + sep, "")
    return text


def _condense(cmd: list, raw_text: str, code: int, full_path: str, max_tokens: int,
              elapsed: float | None, tool: str | None) -> str:
    text = clean(raw_text)
    raw_tokens = tokens(raw_text)
    ad = None
    if tool and tool != "auto":
        from .adapters import load
        ad = next((m for m in load() if m.NAME == tool or tool in getattr(m, "ALIASES", ())), None)
    ad = ad or pick(cmd, text)
    parsed = None
    if ad is not None:
        try:
            parsed = ad.parse(text, code)
        except Exception:  # an adapter bug must never hide the output
            parsed = None
    if parsed is not None:
        failed_but_nothing = code != 0 and not parsed.failures and not parsed.notes
        empty = not parsed.failures and not parsed.warnings and not parsed.counts and not parsed.notes
        if not failed_but_nothing and not empty:
            out = render(parsed, code, full_path, max_tokens, elapsed)
            if tokens(out) < raw_tokens:
                return out
    return generic_render(_strip_cwd(text), code, full_path, max_tokens, elapsed, "generic")


def generic_render(text: str, code: int, full_path: str, max_tokens: int, elapsed: float | None, label: str = "generic") -> str:
    head = f"exit={code} {'ok' if code == 0 else 'FAIL'} {label}" + (f" {elapsed:.1f}s" if elapsed is not None else "") + f" full={full_path}"
    body = generic.condense_text(text, max(max_tokens - tokens(head) - 4, 100))
    return "\n".join([head, *body])


def clamp(out: str, max_tokens: int) -> str:
    """Hard cap: keep the header line, cut the rest, say how much was cut (tokens(result) <= max_tokens when the header fits)."""
    if tokens(out) <= max_tokens:
        return out
    lines = out.split("\n")
    head, rest = lines[0], lines[1:]
    keep: list = []
    for ln in rest:
        trial = "\n".join([head, *keep, ln, f"+{len(rest) - len(keep)} more lines in full log"])
        if tokens(trial) > max_tokens:
            break
        keep.append(ln)
    while True:
        res = "\n".join([head, *keep, f"+{len(rest) - len(keep)} more lines in full log"])
        if tokens(res) <= max_tokens or not keep:
            return res
        keep.pop()


def condense_output(cmd: list, raw_text: str, code: int, full_path: str, max_tokens: int = DEFAULT_MAX_TOKENS,
                    elapsed: float | None = None, tool: str | None = None) -> str:
    return clamp(_condense(cmd, raw_text, code, full_path, max_tokens, elapsed, tool), max_tokens)
