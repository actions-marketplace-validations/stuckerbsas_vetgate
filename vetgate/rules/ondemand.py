"""Rules on demand: for one file, only the few rule "traps" that name it or its folder, not the whole rule file.

A rule file (`rules split` output, or any `.md` with a `paths:` frontmatter) is cut into traps: each paragraph that
starts with a bold title (`**Amendment approved (date) - x:**`) plus the lists and paragraphs under it. Each trap is
tied to repo files the same way `rules split` infers globs (names of code, tables and paths it mentions). For a file:
the rules whose `paths:` match it, and of those the traps that name the file (best first), then traps that name a
file in the same folder. Deterministic and local, no model calls.

Where the rule files live: `.agent-rules/` when it exists, else `.claude/rules/`. Claude Code loads every
`.claude/rules` file whole when a matching file is opened, so the pre-tool hook stays silent for that folder (it
would only add a copy). To get traps instead of whole files in Claude Code, keep the rule files in `.agent-rules/`
(`vetgate rules split --rules-dir .agent-rules`).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from . import split as S

AGENT_DIR = ".agent-rules"
CLAUDE_DIR = ".claude/rules"
INDEX_VERSION = 1
_BOLD_START = re.compile(r"^\*\*(.+?)\*\*")
_LIST_TOP = re.compile(r"^(\d+[.)]|[-*+])\s+")


@dataclass
class Trap:
    title: str
    text: str
    files: dict = field(default_factory=dict)   # repo file -> score (how strongly the trap names it)


@dataclass
class Rule:
    path: str            # relative to the repo root
    title: str
    globs: list
    traps: list


def rules_dir(root: Path, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    return AGENT_DIR if (root / AGENT_DIR).is_dir() else CLAUDE_DIR


# ------------------------------------------------------------------ parsing

def frontmatter(text: str) -> tuple[list, str]:
    """(paths globs, body). No frontmatter or no `paths:` -> ([], body)."""
    if not text.startswith("---"):
        return [], text
    end = text.find("\n---", 3)
    if end < 0:
        return [], text
    head, body = text[3:end], text[end + 4:].lstrip("\r\n")
    globs, in_paths = [], False
    for ln in head.splitlines():
        if re.match(r"^paths\s*:", ln):
            rest = ln.split(":", 1)[1].strip()
            in_paths = not rest
            if rest.startswith("["):
                globs += [g.strip().strip("'\"") for g in rest.strip("[]").split(",") if g.strip()]
            elif rest:
                globs.append(rest.strip("'\""))
        elif in_paths and re.match(r"^\s+-\s+", ln):
            globs.append(re.sub(r"^\s+-\s+", "", ln).strip().strip("'\""))
        elif ln.strip() and not ln.startswith(" "):
            in_paths = False
    return [g for g in globs if g], body


def split_traps(body: str) -> tuple[str, list]:
    """(rule title, traps). The `# title`, the 'Moved from CLAUDE.md' line and the quoted headline are not traps:
    the headline already stays in CLAUDE.md."""
    lines = body.splitlines()
    title, rest = "", []
    for i, ln in enumerate(lines):
        if not title and ln.startswith("# "):
            title = ln[2:].strip()
            continue
        if ln.startswith("Moved from CLAUDE.md by") or ln.startswith(">"):
            continue
        rest = lines[i:]
        if ln.strip():
            break
    ind = min((len(l) - len(l.lstrip(" ")) for l in rest if l.strip()), default=0)
    rest = [l[ind:] if l.strip() else "" for l in rest]
    blocks, cur = [], []
    for ln in rest + [""]:
        if ln.strip():
            cur.append(ln)
        elif cur:
            bi = min(len(l) - len(l.lstrip(" ")) for l in cur)   # rules split keeps the item's indent: mixed per block
            blocks.append([l[bi:] for l in cur])
            cur = []
    starts = [k for k, b in enumerate(blocks) if _BOLD_START.match(b[0]) and not (k and _emphasis(b[0]))]
    if not starts:   # no bold titles: top-level list items, else one trap
        items, cur = [], []
        for b in blocks:
            for ln in b:
                if _LIST_TOP.match(ln) and cur:
                    items.append(cur)
                    cur = []
                cur.append(ln)
        if cur:
            items.append(cur)
        return title, [Trap(_title(x[0]), "\n".join(x) + "\n") for x in items if x]
    traps = []
    if starts[0] > 0:
        pre = blocks[:starts[0]]
        traps.append(Trap(_title(pre[0][0]), "\n\n".join("\n".join(b) for b in pre) + "\n"))
    for j, s in enumerate(starts):
        e = starts[j + 1] if j + 1 < len(starts) else len(blocks)
        traps.append(Trap(_title(blocks[s][0]), "\n\n".join("\n".join(b) for b in blocks[s:e]) + "\n"))
    return title, traps


def _emphasis(line: str) -> bool:
    """A short bold sentence without a parenthesis ("**Nothing else widens.**") stresses the item above it: not a new trap."""
    m = _BOLD_START.match(line)
    return bool(m) and len(m.group(1)) <= 60 and "(" not in m.group(1)


def _title(line: str) -> str:
    m = _BOLD_START.match(line)
    t = m.group(1) if m else _LIST_TOP.sub("", line)
    return t.strip().rstrip(":")[:120]


@lru_cache(maxsize=4096)
def glob_rx(g: str) -> re.Pattern:
    """Claude-style path glob: ** any depth, * one segment, ?, {a,b}."""
    out, i = [], 0
    while i < len(g):
        c = g[i]
        if g.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif g.startswith("**", i):
            out.append(".*")
            i += 2
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "{" and "}" in g[i:]:
            j = g.index("}", i)
            out.append("(?:" + "|".join(re.escape(x) for x in g[i + 1:j].split(",")) + ")")
            i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def matches(globs: list, rel: str) -> bool:
    return any(glob_rx(g.lstrip("./")).match(rel) for g in globs)


# ------------------------------------------------------------------ index

def load_rules(root: Path, rdir: str) -> list:
    d = root / rdir
    out = []
    for p in sorted(d.glob("*.md")) if d.is_dir() else []:
        globs, body = frontmatter(p.read_text(encoding="utf-8", errors="replace"))
        if not globs:   # no paths: the rule is always loaded anyway, nothing to give on demand
            continue
        title, traps = split_traps(body)
        out.append(Rule(p.relative_to(root).as_posix(), title or p.stem, globs, traps))
    return out


def tie_files(root: Path, rules: list, db: Path | None = None, max_token_files: int = 25) -> None:
    """Fill each trap's files: repo files its named code, tables and paths point to (same inference as `rules split`)."""
    files = S.repo_files(root)
    fileset = set(files)
    per, all_id, all_p = {}, set(), set()
    for r in rules:
        for t in r.traps:
            idt, pt = S.extract_tokens(t.text)
            per[id(t)] = (idt, pt)
            all_id |= idt
            all_p |= pt
    lit = S.scan_literals(root, files, all_id)
    defs = S.graph_defs(db, all_id)
    pm = S.match_paths(all_p, files)
    for r in rules:
        for t in r.traps:
            idt, pt = per[id(t)]
            score: dict = {}
            for tok in idt:
                fs = (lit.get(tok, set()) | defs.get(tok, set())) & fileset
                if 0 < len(fs) <= max_token_files:
                    w = 1.0 if len(fs) <= 3 else 0.5   # a name found in few files is a strong pointer
                    for f in fs:
                        score[f] = score.get(f, 0) + w
            for p in pt:
                fs = pm.get(p, set())
                if 0 < len(fs) <= max_token_files * 4:
                    for f in fs:
                        score[f] = score.get(f, 0) + 2.0
            t.files = score


def _stamp(root: Path, rdir: str) -> dict:
    d = root / rdir
    return {p.name: [p.stat().st_mtime_ns, p.stat().st_size] for p in sorted(d.glob("*.md"))} if d.is_dir() else {}


def build(root: Path, rdir: str, db: Path | None = None) -> list:
    rules = load_rules(root, rdir)
    if rules:
        tie_files(root, rules, db if db and Path(db).exists() else None)
    return rules


def load_index(root: Path, rdir: str, cache: Path | None = None, db: Path | None = None, build_if_stale: bool = True) -> list | None:
    """Rules with their traps tied to files, cached in `.vetgate/rules-index.json` until a rule file changes.
    Building scans the repo's text (minutes on a large repo): with build_if_stale=False a stale cache gives None."""
    cache = cache or (root / ".vetgate" / "rules-index.json")
    stamp = _stamp(root, rdir)
    try:
        d = json.loads(cache.read_text(encoding="utf-8"))
        if d.get("v") == INDEX_VERSION and d.get("dir") == rdir and d.get("stamp") == stamp:
            return [Rule(r["path"], r["title"], r["globs"], [Trap(**t) for t in r["traps"]]) for r in d["rules"]]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    if not build_if_stale:
        return None
    rules = build(root, rdir, db or (root / ".vetgate" / "graph.db"))
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps({"v": INDEX_VERSION, "dir": rdir, "stamp": stamp, "rules": [
            {"path": r.path, "title": r.title, "globs": r.globs, "traps": [t.__dict__ for t in r.traps]} for r in rules]},
            ensure_ascii=False), encoding="utf-8")
    except OSError:
        pass
    return rules


# ------------------------------------------------------------------ query

def for_file(rules: list, rel: str, max_traps: int = 3) -> list:
    """[(rule, [(trap index, trap)], n_traps)] for the rules whose paths match `rel`; at most `max_traps` traps in all
    (0 = no limit): traps that name the file first, then traps that name a file in the same folder."""
    rel = rel.replace("\\", "/").lstrip("./")
    folder = rel.rsplit("/", 1)[0] if "/" in rel else ""
    ranked, hit = [], []
    for ri, r in enumerate(rules):
        if not matches(r.globs, rel):
            continue
        hit.append(r)
        for ti, t in enumerate(r.traps):
            exact = t.files.get(rel, 0)
            near = sum(1 for f in t.files if (f.rsplit("/", 1)[0] if "/" in f else "") == folder) if folder else 0
            if exact or near:
                ranked.append(((exact > 0, exact, near, -len(t.files), -ri, -ti), r, ti, t))
    ranked.sort(key=lambda x: x[0], reverse=True)
    if max_traps:
        ranked = ranked[:max_traps]
    out = []
    for r in hit:
        mine = sorted((ti, t) for _, rr, ti, t in ranked if rr is r)
        out.append((r, mine, len(r.traps)))
    return out


def render(res: list, rel: str, show_all_hint: bool = True) -> str:
    if not res:
        return ""
    parts = []
    for r, traps, n in res:
        head = f"## {r.title} ({r.path}): {len(traps)} of {n} traps apply to {rel}"
        if not traps:
            head = f"## {r.title} ({r.path}): applies to {rel}, but none of its {n} traps names this file or its folder"
        parts.append(head + "\n\n" + "\n".join(t.text.rstrip() + "\n" for _, t in traps))
    hint = f"\nAll traps: `vetgate rules for {rel} --all`.\n" if show_all_hint and any(len(t) < n for _, t, n in res) else ""
    return "\n".join(p.rstrip() + "\n" for p in parts) + hint
