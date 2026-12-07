"""Adapters: each module exposes NAME, match(cmd_tokens) -> int score by command, sniff(text) -> int score by output, parse(text, exit_code) -> Parsed | None."""
from __future__ import annotations

import os
from importlib import import_module

MODULES = ("pytest_", "dotnet", "jsrunners", "tsc", "eslint", "npmbuild")


def load():
    return [import_module(f"{__package__}.{m}") for m in MODULES]


def cmd_words(cmd: list) -> list:
    """Normalised command words: basename of exe without extension, lower-case; wrappers (npx, uv run, python -m) are kept as words."""
    out = []
    for i, c in enumerate(cmd):
        if i == 0 or not out or c.startswith("-") is False:
            base = os.path.basename(c.replace("\\", "/"))
            for ext in (".exe", ".cmd", ".bat", ".ps1"):
                if base.lower().endswith(ext):
                    base = base[: -len(ext)]
            out.append(base.lower())
    return out


def pick(cmd: list, text: str):
    """Best adapter by command first, then by output sniffing. Returns module or None."""
    mods = load()
    words = cmd_words(cmd)
    best, score = None, 0
    for m in mods:
        s = m.match(words) * 10 + m.sniff(text)
        if s > score:
            best, score = m, s
    return best if score > 0 else None
