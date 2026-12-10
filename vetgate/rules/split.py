"""Split a large CLAUDE.md into always-loaded headlines and path-scoped `.claude/rules/*.md` files.

Deterministic, local, no model calls. See `vetgate/rules/__init__.py` for the idea.

Units: every top-level list item (`1. ...`, `- ...` at column 0) inside a heading section, or the whole body of a
section without list items. A unit is moved when it is large (`min_bytes`), its detail names code that the repo
contains, and the inferred globs stay narrow (`max_cover` of the files). The headline (first paragraph) stays.
"""
from __future__ import annotations

import os
import re
import sqlite3
import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

POINTER_MARK = "<!-- vetgate:rules "  # marks a kept headline whose detail lives in a rules file

_FENCE = re.compile(r"^\s*(```|~~~)")
_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_ITEM = re.compile(r"^(\d+[.)]|[-*+])\s+")
_BACKTICK = re.compile(r"`([^`\n]+)`")
_IDENT = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]{3,}(?![A-Za-z0-9_])")
_PATHLIKE = re.compile(r"^[\w.\-/\\*]+$")
_BOLD = re.compile(r"\*\*(.+?)\*\*")

SKIP_EXT = {".md", ".mdx", ".txt", ".rst", ".lock", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf",
            ".zip", ".gz", ".dll", ".exe", ".pdb", ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".snk", ".pfx"}
MAX_SCAN_BYTES = 512 * 1024

# Identifier-shaped words that are prose or framework noise, never a useful trigger on their own.
_STOP = {"true", "false", "null", "none", "this", "that", "with", "from", "into", "only", "must", "never", "always",
         "string", "number", "object", "async", "await", "return", "select", "insert", "update", "delete", "where",
         "table", "index", "public", "private", "static", "class", "function", "const", "TODO", "FIXME", "http",
         "https", "json", "yaml"}


@dataclass
class Unit:
    section: str
    kind: str              # "item" | "section"
    start: int             # line index of the unit's first line
    end: int               # exclusive
    head_end: int          # exclusive end of the headline (first paragraph)
    marker_indent: int     # continuation indent for an item (0 for a section)
    text: str = ""
    detail: str = ""
    headline: str = ""
    # filled by plan()
    slug: str = ""
    tokens: dict = field(default_factory=dict)   # token -> files it hits (after the generic filter)
    files: list = field(default_factory=list)
    globs: list = field(default_factory=list)
    cover: float = 0.0
    trigger: float | None = None
    decision: str = ""

    @property
    def size(self) -> int:
        return len(self.text.encode("utf-8"))

    @property
    def detail_size(self) -> int:
        return len(self.detail.encode("utf-8"))


def parse_units(text: str) -> tuple[list[str], list[Unit]]:
    lines = text.splitlines(keepends=True)
    heads = []  # (line, level, title)
    fence = False
    for i, ln in enumerate(lines):
        if _FENCE.match(ln):
            fence = not fence
            continue
        if not fence:
            m = _HEADING.match(ln)
            if m:
                heads.append((i, len(m.group(1)), m.group(2)))
    units: list[Unit] = []
    bounds = [h[0] for h in heads] + [len(lines)]
    for k, (hl, _lvl, title) in enumerate(heads):
        b0, b1 = hl + 1, bounds[k + 1]
        items = []
        fence = False
        for i in range(b0, b1):
            if _FENCE.match(lines[i]):
                fence = not fence
                continue
            if not fence and _ITEM.match(lines[i]):
                items.append(i)
        if items:
            for j, s in enumerate(items):
                e = items[j + 1] if j + 1 < len(items) else b1
                ind = _ITEM.match(lines[s]).end()
                units.append(_mk(lines, title, "item", s, e, ind))
        else:
            s = b0
            while s < b1 and not lines[s].strip():
                s += 1
            if s < b1:
                units.append(_mk(lines, title, "section", s, b1, 0))
    return lines, units


def _mk(lines, title, kind, s, e, ind) -> Unit:
    while e > s and not lines[e - 1].strip():
        e -= 1
    h = s
    while h < e and lines[h].strip():
        h += 1
    u = Unit(section=title, kind=kind, start=s, end=e, head_end=h, marker_indent=ind)
    u.text = "".join(lines[s:e])
    u.headline = "".join(lines[s:h])
    u.detail = _dedent("".join(lines[h:e]))
    return u


def _dedent(s: str) -> str:
    ls = s.splitlines(keepends=True)
    ind = min((len(l) - len(l.lstrip(" ")) for l in ls if l.strip()), default=0)
    return "".join(l[ind:] if l.strip() else l for l in ls).strip("\n") + "\n"


def slugify(u: Unit) -> str:
    m = _BOLD.search(u.headline)
    base = m.group(1) if m else u.headline.splitlines()[0] if u.headline else u.section
    num = re.match(r"^(\d+)", u.headline.strip())
    s = unicodedata.normalize("NFKD", base).encode("ascii", "ignore").decode()
    s = re.sub(r"[^A-Za-z0-9]+", "-", s).strip("-").lower()
    s = "-".join(s.split("-")[:7])[:50].strip("-") or "rule"
    return (f"rule-{num.group(1)}-" if num else "") + s


# ------------------------------------------------------------------ tokens and repo files

def extract_tokens(detail: str) -> tuple[set, set]:
    """(identifier tokens, path tokens) named by a rule's detail."""
    idents, paths = set(), set()
    for span in _BACKTICK.findall(detail):
        for part in re.split(r"[\s,;()=<>\[\]{}|\"']+", span):
            p = part.strip(".:")
            if not p:
                continue
            if ("/" in p or "\\" in p or re.search(r"\.[A-Za-z]{1,5}$", p)) and _PATHLIKE.match(p) and not p.startswith("http"):
                paths.add(p.replace("\\", "/"))
            for idm in _IDENT.finditer(p):
                idents.add(idm.group(0))
    for idm in _IDENT.finditer(_BACKTICK.sub(" ", detail)):
        w = idm.group(0)
        if "_" in w.strip("_") or re.search(r"[a-z][A-Z]", w):
            idents.add(w)
    idents = {t for t in idents if t not in _STOP and t.lower() not in _STOP and not t.isdigit()}
    return idents, paths


def repo_files(root: Path) -> list[str]:
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"], capture_output=True, check=True).stdout
        files = [f for f in out.decode("utf-8", "replace").split("\0") if f]
    except (OSError, subprocess.CalledProcessError):
        files = []
        for d, dn, fn in os.walk(root):
            dn[:] = [x for x in dn if not x.startswith(".") and x not in ("node_modules", "bin", "obj")]
            for f in fn:
                files.append(Path(d, f).relative_to(root).as_posix())
    return sorted(f for f in files if Path(f).suffix.lower() not in SKIP_EXT and Path(f).name.lower() != "claude.md"
                  and not f.startswith(".claude/"))


def scan_literals(root: Path, files: list[str], tokens: set) -> dict:
    """token -> set(files) for whole-word occurrences in the repo's text files."""
    hits: dict = {t: set() for t in tokens}
    if not tokens:
        return hits
    rx = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(re.escape(t) for t in sorted(tokens, key=len, reverse=True)) + r")(?![A-Za-z0-9_])")
    for f in files:
        p = root / f
        try:
            if p.stat().st_size > MAX_SCAN_BYTES:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if b"\0" in data[:4096]:
            continue
        for t in set(rx.findall(data.decode("utf-8", "replace"))):
            hits[t].add(f)
    return hits


def graph_defs(db: Path | None, tokens: set) -> dict:
    """token -> files that define it as a symbol or a table (graph), when a graph exists."""
    out: dict = {t: set() for t in tokens}
    if not db or not Path(db).exists() or not tokens:
        return out
    con = sqlite3.connect(f"file:{Path(db).as_posix()}?mode=ro", uri=True)
    try:
        for t in tokens:
            for (p,) in con.execute("SELECT DISTINCT f.path FROM symbols s JOIN files f ON f.id=s.file_id WHERE s.name=?", (t,)):
                out[t].add(p)
            try:
                for (p,) in con.execute("SELECT DISTINCT f.path FROM x_tab x JOIN files f ON f.id=x.fid WHERE x.name=?", (t,)):
                    out[t].add(p)
            except sqlite3.Error:
                pass
    finally:
        con.close()
    return out


def match_paths(ptoks: set, files: list[str]) -> dict:
    out = {}
    for p in ptoks:
        q = p.strip("/").replace("**", "").replace("*", "").strip("/")
        if not q:
            continue
        out[p] = {f for f in files if f == q or f.endswith("/" + q) or f.startswith(q + "/") or ("/" + q + "/") in ("/" + f)}
    return out


# ------------------------------------------------------------------ globs

def compact_globs(chosen: set, files: list[str], density: float = 0.5, min_dir_hits: int = 3, max_globs: int = 400) -> list[str]:
    """Exact files, folded into `dir/**` where most of a directory's files are chosen."""
    from collections import Counter
    tot, hit = Counter(), Counter()
    for f in files:
        for d in _parents(f):
            tot[d] += 1
    for f in chosen:
        for d in _parents(f):
            hit[d] += 1
    globs, covered = [], set()
    for f in sorted(chosen):
        pick = None
        for d in reversed(_parents(f)):        # highest qualifying ancestor wins
            if hit[d] >= min_dir_hits and hit[d] / tot[d] >= density:
                pick = d
                break
        if pick:
            if pick not in covered:
                covered.add(pick)
        else:
            globs.append(f)
    dirs = {d for d in covered if not any(d != o and d.startswith(o + "/") for o in covered)}
    exact = {g for g in globs if not any(g.startswith(d + "/") for d in dirs)}
    # Too many globs: fold the directory that removes the most entries per file it adds, until under the cap.
    while len(dirs) + len(exact) > max_globs:
        best, best_key = None, None
        cands = {d for f in exact for d in _parents(f)} | {p for d in dirs for p in _parents(d + "/x")[:-1]}
        for d in cands:
            inside = sum(1 for f in exact if f.startswith(d + "/")) + sum(1 for o in dirs if o.startswith(d + "/"))
            if inside < 2:
                continue
            key = ((inside - 1) / max(tot[d] - hit[d], 1), d.count("/"), d)
            if best_key is None or key > best_key:
                best, best_key = d, key
        if best is None:
            break
        exact = {f for f in exact if not f.startswith(best + "/")}
        dirs = {o for o in dirs if not o.startswith(best + "/")} | {best}
    return sorted([d + "/**" for d in dirs] + list(exact))


def _parents(f: str) -> list[str]:
    parts = f.split("/")[:-1]
    return ["/".join(parts[:i]) for i in range(1, len(parts) + 1)]


def glob_match(g: str, f: str) -> bool:
    return f.startswith(g[:-3] + "/") if g.endswith("/**") else f == g


def git_trigger_rate(root: Path, globs: list[str], days: int) -> float | None:
    try:
        out = subprocess.run(["git", "-C", str(root), "log", f"--since={days}.days", "--no-merges", "--format=format:@@", "--name-only"],
                             capture_output=True, check=True).stdout.decode("utf-8", "replace")
    except (OSError, subprocess.CalledProcessError):
        return None
    commits = [[l for l in c.splitlines() if l.strip()] for c in out.split("@@")[1:]]
    commits = [c for c in commits if c]
    if not commits:
        return None
    n = sum(1 for c in commits if any(glob_match(g, f) for g in globs for f in c))
    return n / len(commits)


# ------------------------------------------------------------------ plan and apply

@dataclass
class Plan:
    source: Path
    lines: list
    units: list
    before: int
    after: int = 0


def plan(claude_md: Path, root: Path, db: Path | None = None, min_bytes: int = 3000, max_token_files: int = 25,
         min_score: int = 2, max_cover: float = 0.25, git_days: int = 0, rules_dir: str = ".claude/rules") -> Plan:
    text = claude_md.read_text(encoding="utf-8")
    lines, units = parse_units(text)
    files = repo_files(root)
    cands = [u for u in units if u.size >= min_bytes and u.detail_size >= 0.6 * min_bytes and POINTER_MARK not in u.text]
    for u in units:
        u.decision = "small" if u not in cands else ""
    all_id, all_p = set(), set()
    per = {}
    for u in cands:
        idt, pt = extract_tokens(u.detail)
        per[id(u)] = (idt, pt)
        all_id |= idt
        all_p |= pt
    lit = scan_literals(root, files, all_id)
    defs = graph_defs(db, all_id)
    pmatch = match_paths(all_p, files)
    fileset = set(files)
    used = set()
    for u in cands:
        idt, pt = per[id(u)]
        toks = {}
        for t in idt:
            fs = (lit.get(t, set()) | defs.get(t, set())) & fileset
            if 0 < len(fs) <= max_token_files:
                toks[t] = fs
        for p in pt:
            fs = pmatch.get(p, set())
            if 0 < len(fs) <= max_token_files * 4:
                toks[p] = fs
        u.tokens = toks
        score = {}
        for t, fs in toks.items():
            w = min_score if t in pt else 1        # an explicit path counts as enough on its own
            for f in fs:
                score[f] = score.get(f, 0) + w
        chosen = {f for f, s in score.items() if s >= min_score}
        u.files = sorted(chosen)
        u.globs = compact_globs(chosen, files) if chosen else []
        matched = sum(1 for f in files if any(glob_match(g, f) for g in u.globs))
        u.cover = matched / len(files) if files else 0.0
        if git_days and u.globs:
            u.trigger = git_trigger_rate(root, u.globs, git_days)
        if not u.globs:
            u.decision = "kept: names no code in the repo"
        elif u.cover > max_cover:
            u.decision = f"kept: too broad ({u.cover:.0%} of files)"
        else:
            u.decision = "split"
            s = slugify(u)
            base, k = s, 2
            while s in used:
                s, k = f"{base}-{k}", k + 1
            used.add(s)
            u.slug = s
    p = Plan(source=claude_md, lines=lines, units=units, before=len(text.encode("utf-8")))
    p.after = len(render_claude_md(p, rules_dir).encode("utf-8"))
    return p


def _scope_hint(u: Unit, n: int = 3) -> str:
    gs = sorted(u.globs, key=lambda g: (not g.endswith("/**"), g))[:n]
    return ", ".join(f"`{g}`" for g in gs) + (", ..." if len(u.globs) > n else "")


def _how(rules_dir: str) -> str:
    """Claude Code loads .claude/rules by itself; any other folder is served trap by trap by `vetgate rules for`."""
    if rules_dir.strip("./").replace("\\", "/") == "claude/rules":
        return "It loads by itself when you open"
    return "The parts that apply come from `vetgate rules for FILE` (automatic with the rules hook) when you open"


def render_claude_md(p: Plan, rules_dir: str = ".claude/rules") -> str:
    out, i = [], 0
    split = sorted((u for u in p.units if u.decision == "split"), key=lambda u: u.start)
    for u in split:
        out.extend(p.lines[i:u.head_end])
        ind = " " * u.marker_indent
        nl = "\n" if not out or out[-1].endswith("\n") else ""
        out.append(f"{nl}{ind}{POINTER_MARK}{u.slug} -->Detail moved to `{rules_dir}/{u.slug}.md` "
                   f"({u.detail_size // 1024 or 1} KB). {_how(rules_dir)} {_scope_hint(u)}. "
                   f"Read it before planning a change in that area.\n")
        trail = p.lines[u.end - 1] if u.end > u.start else ""
        i = u.end
        # keep the blank line(s) that separated this unit from the next one
    out.extend(p.lines[i:])
    return "".join(out)


def render_rule_file(u: Unit) -> str:
    title = (_BOLD.search(u.headline).group(1).rstrip(": ") if _BOLD.search(u.headline) else u.section)
    fm = "---\npaths:\n" + "".join(f'  - "{g}"\n' for g in u.globs) + "---\n"
    head = _dedent(u.headline).strip()
    return (f"{fm}# {u.section}: {title}\n\n"
            f"Moved from CLAUDE.md by `vetgate rules split`. The rule's headline stays there:\n\n"
            + "".join("> " + l + "\n" if l.strip() else ">\n" for l in head.splitlines())
            + "\n" + u.detail)


def apply(p: Plan, out_root: Path, rules_dir: str = ".claude/rules", force: bool = False) -> list[Path]:
    """Write the slim CLAUDE.md (at the same relative place under `out_root`) and the rule files."""
    written = []
    rd = out_root / rules_dir
    targets = [(rd / f"{u.slug}.md", render_rule_file(u)) for u in p.units if u.decision == "split"]
    for t, _ in targets:
        if t.exists() and not force:
            raise FileExistsError(f"{t} exists (use --force to overwrite)")
    rd.mkdir(parents=True, exist_ok=True)
    for t, body in targets:
        t.write_text(body, encoding="utf-8", newline="\n")
        written.append(t)
    cm = out_root / "CLAUDE.md"
    cm.write_text(render_claude_md(p, rules_dir), encoding="utf-8", newline="\n")
    written.append(cm)
    return written


def report(p: Plan, verbose: bool = False) -> str:
    rows = [f"CLAUDE.md: {p.before / 1024:.1f} KB -> {p.after / 1024:.1f} KB always loaded "
            f"(-{1 - p.after / p.before:.0%}, ~{(p.before - p.after) // 4:,} tokens per call)"]
    for u in sorted((u for u in p.units if u.decision and u.decision != "small"), key=lambda u: -u.size):
        name = (_BOLD.search(u.headline).group(1).rstrip(": ") if _BOLD.search(u.headline) else u.section)[:60]
        trig = f", git {u.trigger:.0%} of commits" if u.trigger is not None else ""
        rows.append(f"- {name}: {u.size / 1024:.1f} KB, {u.decision}"
                    + (f" -> {u.slug}.md, {len(u.globs)} globs, {u.cover:.1%} of files{trig}" if u.decision == "split" else ""))
        if verbose and u.globs:
            rows.extend(f"    {g}" for g in u.globs)
            rows.append("    tokens: " + ", ".join(sorted(u.tokens)[:30]))
    return "\n".join(rows)
