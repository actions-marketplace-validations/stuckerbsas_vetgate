"""npm / pnpm / yarn / bun / npx wrappers: delegate to whichever tool adapter recognises the output underneath."""
from __future__ import annotations

NAME = "npm"
RUNNERS = ("npm", "pnpm", "yarn", "bun", "npx", "bunx", "turbo", "nx")
VERBS = ("run", "test", "build", "lint", "exec", "t", "dlx", "x", "ci", "install")


def match(words):
    if words and words[0] in RUNNERS:
        return 1
    return 0


def sniff(text):
    return 0


def parse(text, code):
    from . import load
    best, score = None, 0
    for m in load():
        if m is __import__(__name__, fromlist=["x"]):
            continue
        s = m.sniff(text)
        if s > score:
            best, score = m, s
    if best is None:
        return None
    p = best.parse(text, code)
    if p is not None and code != 0 and not p.notes:
        pass
    return p
