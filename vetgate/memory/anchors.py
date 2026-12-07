"""File anchors: path + content hash (+ line-range hash with relocation) + optional code-graph symbol."""
from __future__ import annotations

import re
import sqlite3
from pathlib import Path

from .util import is_abs, posix, read_text, sha, under

IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{4,}")


def block_hash(lines: list[str]) -> str:
    return sha("\n".join(x.rstrip() for x in lines))


def lits_from(text: str) -> list[str]:
    """Identifier-like literals (camelCase, PascalCase, snake_case) worth looking for in code."""
    out = []
    for m in IDENT.findall(text):
        if (re.search(r"[a-z][A-Z]", m) or "_" in m or re.match(r"^[A-Z][a-z]+[A-Z]", m)) and m not in out:
            out.append(m)
    return out[:6]


class GraphLink:
    """Optional: name the innermost symbol around a line using `.vetgate/graph.db` (see vetgate/graph). No-op if absent."""

    def __init__(self, start: str | None):
        self.db = None
        self.root = None
        if not start:
            return
        try:
            p = Path(posix(start)).resolve()
            for d in [p, *p.parents]:
                g = d / ".vetgate" / "graph.db"
                if g.exists():
                    self.db = sqlite3.connect(f"file:{g.as_posix()}?mode=ro", uri=True)
                    self.root = d.as_posix()
                    break
        except (OSError, sqlite3.Error):
            self.db = None

    def symbol(self, abs_path: str, line: int | None) -> str:
        if not self.db or not line:
            return ""
        rel = under(abs_path, self.root)
        if rel is None:
            return ""
        try:
            r = self.db.execute("SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=? AND s.start<=? AND s.end>=? "
                                "ORDER BY (s.end-s.start) LIMIT 1", (rel, line, line)).fetchone()
            return r[0] if r else ""
        except sqlite3.Error:
            return ""


class Anchorer:
    def __init__(self, roots: list[str], graph: GraphLink | None = None):
        self.roots = [posix(r).rstrip("/") for r in roots if r]
        self.graph = graph or GraphLink(None)

    def resolve(self, path: str) -> tuple[Path | None, str]:
        """-> (existing file, key as stored: relative to its root when inside one, else absolute). Sets self.hit_root."""
        self.hit_root = ""
        p = posix(path)
        cands = [p] if is_abs(p) else [f"{r}/{p}" for r in self.roots]
        for c in cands:
            if Path(c).is_file():
                for r in self.roots:
                    rel = under(c, r)
                    if rel is not None:
                        self.hit_root = r
                        return Path(c), rel
                return Path(c), posix(c)
        return None, ""

    def make(self, path: str, a: int | None = None, b: int | None = None, lits: list[str] | None = None) -> dict | None:
        fp, key = self.resolve(path)
        if fp is None:
            return None
        text = read_text(fp)
        if text is None:
            return None
        lines = text.split("\n")
        an: dict = {"f": key, "h": sha(text)}
        if self.hit_root and self.roots and self.hit_root != self.roots[0]:
            an["r"] = self.hit_root
        if a:
            b = min(b or a, len(lines))
            if a > len(lines):
                return None
            blk = lines[a - 1:b]
            an["l"] = [a, b]
            an["lh"] = block_hash(blk)
            an["first"] = next((x.strip()[:80] for x in blk if x.strip()), "")
            sym = self.graph.symbol(fp.as_posix(), a)
            if sym:
                an["sym"] = sym
        if lits:
            an["lits"] = lits
        return an


def abs_path(anchor: dict, root: str, override_root: str | None = None) -> Path:
    f = anchor["f"]
    if is_abs(f):
        return Path(f)
    return Path(anchor.get("r") or override_root or root or ".") / f
