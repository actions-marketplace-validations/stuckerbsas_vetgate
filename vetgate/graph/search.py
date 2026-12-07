"""Grep-compatible text search with graph facts on top. Same parameters as the usual Grep tool (pattern, path, glob, type,
output_mode, -i, -n, -A/-B/-C, head_limit), so an agent keeps its habit; when the pattern names a symbol, a table or a route
the answer starts with a few 'graph:' lines (definition with line range, caller count and sites, table writers/readers,
route handler) that usually make the follow-up searches unnecessary. Pure Python, no ripgrep needed: file contents are
cached in the process (the MCP server is long-lived)."""
from __future__ import annotations

import fnmatch
import os
import re

SKIP_DIRS = {".git", "node_modules", "bin", "obj", "dist", "build", ".vetgate", "graphify-out", ".next", "coverage", "__pycache__",
             ".venv", "venv", "packages", ".vs", ".idea", "publish", "wwwroot"}
BIN_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".dll", ".exe", ".pdb", ".so", ".woff", ".woff2", ".ttf",
           ".eot", ".mp4", ".mp3", ".db", ".sqlite", ".bin", ".nupkg", ".snk", ".pfx", ".cer", ".jar", ".lock", ".map"}
TYPES = {"cs": (".cs",), "csharp": (".cs",), "ts": (".ts", ".tsx", ".mts", ".cts"), "typescript": (".ts", ".tsx"), "tsx": (".tsx",),
         "js": (".js", ".jsx", ".mjs", ".cjs"), "javascript": (".js", ".jsx", ".mjs", ".cjs"), "sql": (".sql",), "py": (".py",),
         "python": (".py",), "json": (".json",), "md": (".md",), "ps1": (".ps1", ".psm1", ".psd1"), "powershell": (".ps1", ".psm1"),
         "php": (".php",), "html": (".html", ".htm"), "css": (".css", ".scss"), "yaml": (".yml", ".yaml"), "xml": (".xml", ".csproj")}
MAX_FILE = 1_500_000
MAX_LINE = 300
_CACHE: dict = {}


def _files(root):
    key = ("files", root)
    if key in _CACHE:
        return _CACHE[key]
    # Like ripgrep's defaults: hidden files/dirs skipped, .gitignore respected (via git when it is a repo).
    out = None
    if os.path.isdir(os.path.join(root, ".git")):
        import subprocess
        r = subprocess.run(["git", "-C", root, "ls-files", "-co", "--exclude-standard"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        if r.returncode == 0:
            out = [p for p in r.stdout.splitlines() if p and not any(s.startswith(".") or s in SKIP_DIRS for s in p.split("/")[:-1])
                   and not p.rsplit("/", 1)[-1].startswith(".") and os.path.splitext(p)[1].lower() not in BIN_EXT]
    if out is None:
        out = []
        for d, dirs, fs in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS and not x.startswith(".")]
            for f in fs:
                if f.startswith(".") or os.path.splitext(f)[1].lower() in BIN_EXT:
                    continue
                out.append(os.path.relpath(os.path.join(d, f), root).replace("\\", "/"))
    out.sort()
    _CACHE[key] = out
    return out


def _text(root, rel):
    key = ("t", root, rel)
    t = _CACHE.get(key)
    if t is None:
        p = os.path.join(root, rel)
        try:
            rr = os.path.realpath(root)
            rp = os.path.realpath(p)
            if os.path.islink(p) or os.path.commonpath([rr, rp]) != rr or os.path.getsize(p) > MAX_FILE:
                t = ""
            else:
                raw = open(p, "rb").read()
                t = "" if b"\0" in raw[:4096] else raw.decode("utf-8", errors="replace")
        except (OSError, ValueError):
            t = ""
        _CACHE[key] = t
    return t


def _braces(g):
    m = re.search(r"\{([^{}]*)\}", g)
    if not m:
        return [g]
    return [x for alt in m.group(1).split(",") for x in _braces(g[:m.start()] + alt + g[m.end():])]


def _glob_ok(rel, globs):
    """ripgrep semantics: '!glob' excludes; if any positive glob is given, the file must match one of them."""
    neg = [g[1:] for g in globs if g.startswith("!")]
    pos = [g for g in globs if not g.startswith("!")]
    if neg and _glob_any(rel, neg):
        return False
    return _glob_any(rel, pos) if pos else True


def _glob_any(rel, globs):
    base = rel.rsplit("/", 1)[-1]
    for g in globs:
        if "/" in g:
            g2 = g[3:] if g.startswith("**/") else g
            if fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(rel, "*/" + g2) or fnmatch.fnmatch(rel, g2):
                return True
        elif fnmatch.fnmatch(base, g):
            return True
    return False


def grep(root, pattern, path=None, glob=None, type=None, output_mode="files_with_matches", ignore_case=False, numbers=True,
         before=0, after=0, head_limit=250, offset=0, multiline=False):
    flags = (re.IGNORECASE if ignore_case else 0) | (re.MULTILINE | re.DOTALL if multiline else 0)
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        return f"error: bad regex: {e}", 0
    root = os.path.abspath(root)
    sub = ""
    if path:
        ap = path if os.path.isabs(path) else os.path.join(root, path)
        sub = os.path.relpath(os.path.abspath(ap), root).replace("\\", "/")
        if sub == ".":
            sub = ""
        if sub.startswith(".."):
            return "error: path outside the project", 0
    globs = [x for g in (glob.split() if glob else []) for x in _braces(g)]
    exts = TYPES.get((type or "").lower())
    lines_out, nfiles = [], 0
    for rel in _files(root):
        if sub and not (rel == sub or rel.startswith(sub + "/")):
            continue
        if exts and not rel.lower().endswith(exts):
            continue
        if not _glob_ok(rel, globs):
            continue
        t = _text(root, rel)
        if not t or not rx.search(t):
            continue
        nfiles += 1
        if output_mode == "files_with_matches":
            lines_out.append(rel)
            continue
        ls = t.split("\n")
        hits = [i for i, l in enumerate(ls) if rx.search(l)]
        if output_mode == "count":
            lines_out.append(f"{rel}:{len(hits)}")
            continue
        shown = set()
        for i in hits:
            for j in range(max(0, i - before), min(len(ls), i + after + 1)):
                if j in shown:
                    continue
                shown.add(j)
                sep = ":" if j == i or j in hits else "-"
                l = ls[j][:MAX_LINE]
                lines_out.append(f"{rel}{sep}{j + 1}{sep}{l}" if numbers else f"{rel}{sep}{l}")
    total = len(lines_out)
    lines_out = lines_out[offset:offset + head_limit] if head_limit else lines_out[offset:]
    if not lines_out:
        return "No matches found", 0
    more = total - offset - len(lines_out)
    if output_mode == "files_with_matches":
        head = f"Found {nfiles} file{'s' if nfiles != 1 else ''}"
        body = "\n".join(lines_out)
    else:
        head = ""
        body = "\n".join(lines_out)
    tail = f"\n[{more} more, raise head_limit or use offset]" if more > 0 else ""
    return (head + "\n" if head else "") + body + tail, nfiles


WORD = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{3,}$")


def _alternatives(pattern):
    """Literal-ish words in the pattern: `Foo|Bar\\.baz|orders` -> Foo, baz, orders (identifiers only, <=4)."""
    p = pattern.replace("\\b", "").replace("\\.", ".").replace("\\(", "").replace("\\s*", " ").replace("\\s+", " ")
    out = []
    for alt in p.split("|"):
        alt = alt.strip("^$()[] ")
        for w in re.split(r"[.\s:<>(,\"'/]+", alt):
            if WORD.match(w) and not re.search(r"[*+?\\{}\[\]]", w) and w not in out:
                out.append(w)
    return out[:4]


def graph_facts(db, pattern, max_lines=10):
    """'graph:' lines for symbols / tables / routes named in the pattern. Exact names only; nothing when unsure."""
    lines = []
    for w in _alternatives(pattern):
        rows = db.execute(
            "SELECT s.id,s.kind,s.name,p.name,f.path,s.start,s.end,s.is_test FROM symbols s JOIN files f ON f.id=s.file_id "
            "LEFT JOIN symbols p ON p.id=s.parent WHERE s.name=? AND s.kind IN ('class','interface','record','struct','enum','method','fn') "
            "ORDER BY s.is_test, s.kind IN ('class','interface','record','struct','enum') DESC LIMIT 4", (w,)).fetchall()
        for sid, kind, name, pn, path, s, e, ist in rows[:3]:
            q = f"{pn}.{name}" if pn and kind in ("method", "fn") else name
            if kind in ("class", "interface", "record", "struct", "enum"):
                users = db.execute("SELECT count(DISTINCT r.file_id) FROM refs r JOIN symbols d ON d.id=r.dst WHERE (d.id=? OR d.parent=?) "
                                   "AND r.conf IN ('r','i') AND r.file_id<>(SELECT file_id FROM symbols WHERE id=?)", (sid, sid, sid)).fetchone()[0]
                lines.append(f"graph: {kind} {q} defined {path}:{s}-{e}; used from {users} other files")
            else:
                cs = db.execute("SELECT f.path,r.line FROM refs r JOIN files f ON f.id=r.file_id WHERE r.dst=? AND r.conf IN ('r','i') "
                                "ORDER BY f.path,r.line", (sid,)).fetchall()
                sites = ", ".join(f"{p}:{l}" for p, l in cs[:4]) + (f" +{len(cs) - 4}" if len(cs) > 4 else "")
                lines.append(f"graph: {kind} {q} defined {path}:{s}-{e}; {len(cs)} resolved call sites" + (f": {sites}" if cs else ""))
        if len(rows) > 3:
            lines.append(f"graph: +{len(rows) - 3} more definitions named {w}")
        t = db.execute("SELECT id,name,fid,line FROM x_tab WHERE lower(name)=lower(?)", (w,)).fetchone()
        if t:
            tid, tname, fid, line = t
            dp = db.execute("SELECT path FROM files WHERE id=?", (fid,)).fetchone() if fid else None
            ws = db.execute("SELECT DISTINCT f.path,e.line FROM x_edge e JOIN files f ON f.id=e.fid WHERE e.kind='t' AND e.b=? AND e.rw LIKE '%w%' ORDER BY f.path LIMIT 4", (tid,)).fetchall()
            rs = db.execute("SELECT count(DISTINCT e.fid) FROM x_edge e WHERE e.kind='t' AND e.b=? AND e.rw NOT LIKE '%w%'", (tid,)).fetchone()[0]
            lines.append(f"graph: table {tname}" + (f" defined {dp[0]}:{line}" if dp else "") +
                         ("; written at " + ", ".join(f"{p}:{l}" for p, l in ws) if ws else "") + f"; read from {rs} files"
                         + "; full chain: graph table " + tname)
        if len(lines) >= max_lines:
            break
    return lines[:max_lines]


def search(root, db, args: dict) -> str:
    pattern = str(args.get("pattern", ""))
    mode = args.get("output_mode") or "files_with_matches"
    c = int(args.get("-C") or args.get("context") or 0)
    body, n = grep(root, pattern, path=args.get("path"), glob=args.get("glob"), type=args.get("type"), output_mode=mode,
                   ignore_case=bool(args.get("-i")), numbers=args.get("-n", True) is not False,
                   before=int(args.get("-B") or c), after=int(args.get("-A") or c),
                   head_limit=int(args.get("head_limit") if args.get("head_limit") is not None else 250), offset=int(args.get("offset") or 0),
                   multiline=bool(args.get("multiline")))
    facts = graph_facts(db, pattern) if db is not None and not body.startswith("error") else []
    return ("\n".join(facts) + "\n--- text matches ---\n" if facts else "") + body
