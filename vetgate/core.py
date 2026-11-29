"""Language-agnostic core: finding schema, severities, file selection, diff mode, rendering."""
import re
import sys
from pathlib import Path

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
IGNORED_DIRS = {"bin", "obj", ".git", "node_modules", "Migrations", "TestResults", "vendor", "dist", "build",
                ".venv", "venv", "__pycache__", "fixtures", ".yarn", ".next", ".nuxt", ".output",
                "coverage", "storybook-static", ".turbo", ".svelte-kit", "bower_components"}
# Agent worktrees / scratch copies duplicate the repo. Skipped only below a directory being scanned
# (relative path), never for a file named explicitly, staged, or edited by the agent.
AGENT_COPY_DIRS = {".claude", ".worktrees", "worktrees"}
# A name alone never hides code from the scanner (anyone can call a folder `wt-x` or `publish`):
# - `*-wt` / `wt-*` is skipped only when it is a git worktree: it (or one of its immediate children) holds a `.git`
#   *file* starting with `gitdir:`;
# - `bin_*` and `publish` are skipped only when git ignores them (hardened `git check-ignore`, else the .gitignore
#   parser) and nothing in them is tracked. `publish/` is still scanned for config / env files: that folder is what
#   reaches the server.
WORKTREE_NAME_RE = re.compile(r"(?i)^(?:\.?[\w.-]*-wt|wt-[\w.-]+)$")
BUILD_COPY_RE = re.compile(r"(?i)^bin_[\w.-]+$")
PUBLISH_DIRS = {"publish"}
# Directories skipped as copies during this run (CLI: `skipped_dirs` in the JSON report, one stderr line otherwise).
SKIPPED_DIRS: set[str] = set()
_copy_cache: dict[tuple[str, bool], bool] = {}


def reset_skipped() -> None:
    SKIPPED_DIRS.clear()
    _copy_cache.clear()


def _is_worktree(d: Path) -> bool:
    def gitfile(p: Path) -> bool:
        g = p / ".git"
        try:
            return g.is_file() and g.read_text(encoding="utf-8", errors="ignore").lstrip().startswith("gitdir:")
        except OSError:
            return False
    if gitfile(d):
        return True
    try:
        return any(c.is_dir() and gitfile(c) for c in d.iterdir())
    except OSError:
        return False


def is_copy_dir(path: Path, config_file: bool = False) -> bool:
    """Is directory `path` an agent / build copy to skip? Decisions are cached and recorded in SKIPPED_DIRS."""
    name = path.name
    key = (str(path), config_file)
    if key in _copy_cache:
        return _copy_cache[key]
    skip = False
    if name in AGENT_COPY_DIRS:
        skip = True
    elif WORKTREE_NAME_RE.match(name):
        skip = _is_worktree(path)
    elif BUILD_COPY_RE.match(name) or (not config_file and name in PUBLISH_DIRS):
        from .gitignore import dir_ignored
        skip = dir_ignored(path)
    _copy_cache[key] = skip
    if skip:
        SKIPPED_DIRS.add(str(path))
    return skip


WHY_FIELDS = ("source", "guard", "sink", "reason")


def make_finding(rule: str, line: int, *, engine: str = "deterministic", confidence: float = 1.0,
                 severity: str | None = None, source: str | None = None, guard: str | None = None,
                 sink: str | None = None, reason: str = "") -> dict:
    """Every finding of every language/focus uses this shape."""
    f = {
        "rule": rule,
        "line": line,
        "engine": engine,
        "confidence": round(float(confidence), 4),
        "source": source,
        "guard": guard,
        "sink": sink,
        "reason": reason,
    }
    if severity:
        f["severity"] = severity
    return f


def short(text: str, limit: int = 120) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


SUPPRESS_RE = re.compile(r"vetgate-ignore(?:\s*:\s*([A-Z_]+(?:\s*,\s*[A-Z_]+)*))?")


def suppressions(source: bytes | None) -> dict[int, set[str] | None]:
    """Line -> suppressed rules (None = all). A `vetgate-ignore[: RULE, ...]` comment covers its line and the next."""
    if not source:
        return {}
    out: dict[int, set[str] | None] = {}
    for i, line in enumerate(source.decode("utf-8", errors="ignore").splitlines(), start=1):
        m = SUPPRESS_RE.search(line)
        if not m or not any(t in line for t in ("//", "#", "/*", "@*", "<!--", "--")):
            continue
        rules = {r.strip() for r in m.group(1).split(",")} if m.group(1) else None
        for ln in (i, i + 1):
            prev = out.get(ln, set())
            out[ln] = None if rules is None or prev is None else (prev | rules)
    return out


def overlong_file(source: bytes, language: str, limit: int | None = None) -> list[dict]:
    """OVERLONG_FILE (quality, low): a source file over `limit` (default: thresholds.DEFAULTS) lines."""
    from .thresholds import DEFAULTS
    limit = limit or DEFAULTS["overlong_file_lines"]
    n = source.count(b"\n") + 1
    if n <= limit:
        return []
    f = make_finding("OVERLONG_FILE", 1, severity="low", source=f"file of {n} lines",
                     guard=f"exceeds {limit} lines", sink="maintainability",
                     reason="Large files mix responsibilities; split into modules with one responsibility each.")
    f["module"] = f"{language}-quality"
    return [f]


def finalize(path: Path, findings: list[dict], min_severity: str, source: bytes | None = None,
             disabled: set[str] | None = None) -> list[dict]:
    """Dedupe by (line, rule) keeping the most severe, apply threshold, suppressions and disabled rules."""
    min_rank = SEVERITY_RANK[min_severity]
    supp = suppressions(source)
    disabled = disabled or set()
    seen, kept = set(), []
    for f in sorted(findings, key=lambda f: (f["line"], f["rule"], -SEVERITY_RANK[f["severity"]])):
        key = (f["line"], f["rule"])
        if key in seen or SEVERITY_RANK[f["severity"]] < min_rank or f["rule"] in disabled:
            continue
        seen.add(key)
        if f["line"] in supp and (supp[f["line"]] is None or f["rule"] in supp[f["line"]]):
            continue
        kept.append({"file": str(path), **f})
    return kept


# ------------------------------------------------------------------ file selection

def _git(cwd: Path, *args: str) -> str:
    from . import gitsafe
    res = gitsafe.run(cwd, *args, timeout=60)
    if res is None:
        raise RuntimeError(f"git {' '.join(args)} failed: git unavailable or timed out")
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout


def files_from_diff(target: Path, ref: str) -> list[Path]:
    """Files changed vs ref plus untracked files, restricted to target when it is a directory."""
    cwd = target if target.is_dir() else target.parent
    top = Path(_git(cwd, "rev-parse", "--show-toplevel").strip())
    names = set(_git(cwd, "diff", "--name-only", "--diff-filter=ACMR", ref, "--").splitlines())
    names |= set(_git(cwd, "ls-files", "--others", "--exclude-standard").splitlines())
    files = [top / n for n in sorted(names)]
    if target.is_dir():
        base = target.resolve()
        files = [f for f in files if f.resolve().is_relative_to(base)]
    return files


def files_from_list(spec: str, base: Path | None = None) -> list[Path]:
    text = sys.stdin.read() if spec == "-" else Path(spec).read_text(encoding="utf-8")
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        p = Path(line)
        if not p.is_absolute() and base is not None and not p.exists():
            p = base / p
        out.append(p)
    return out


def _skip_dirs(f: Path) -> set:
    """SQL migrations are schema, not generated code: .sql files are scanned inside Migrations/."""
    skip = IGNORED_DIRS | AGENT_COPY_DIRS
    return skip - {"Migrations"} if f.suffix.lower() == ".sql" else skip


def expand_targets(targets: list[Path], extensions: set[str], accept=None) -> list[Path]:
    """Files below the targets with one of `extensions`, or for which `accept(path)` is true (name-based packs)."""
    files = []
    for t in targets:
        if t.is_file():
            files.append(t)
        elif t.is_dir():
            for f in t.rglob("*"):
                by_ext = f.suffix.lower() in extensions
                by_name = not by_ext and bool(accept and accept(f))
                if not (by_ext or by_name):
                    continue
                parts = f.relative_to(t).parts[:-1]
                if any(p in _skip_dirs(f) - AGENT_COPY_DIRS for p in parts):
                    continue
                d, copy = t, False
                for p in parts:
                    d = d / p
                    if is_copy_dir(d, by_name):
                        copy = True
                        break
                if not copy:
                    files.append(f)
        else:
            raise FileNotFoundError(f"Target not found: {t}")
    return files


def keep_file(f: Path, explicit: bool, include_tests: bool, is_test) -> bool:
    if not f.is_file():
        return False
    try:
        rel = f.resolve().relative_to(Path.cwd().resolve()).parts
    except ValueError:
        rel = f.parts
    if not explicit and any(part in _skip_dirs(f) - AGENT_COPY_DIRS for part in rel[:-1]):
        return False
    if not include_tests and not explicit and is_test(f):
        return False
    return True


# ------------------------------------------------------------------ rendering

def render_text(results: list[dict]) -> str:
    lines = []
    for r in results:
        for f in r["findings"]:
            lines.append(f"{f['file']}:{f['line']}: [{f['severity'].upper()}] {f['rule']} ({f['engine']}, {f['confidence']})")
            for k in WHY_FIELDS:
                if f.get(k):
                    lines.append(f"    {k:<6}: {f[k]}")
    return "\n".join(lines) if lines else "No findings."


def render_compact(results: list[dict]) -> str:
    """One line per finding, tuned for agents: minimal tokens, still actionable."""
    lines = []
    for r in results:
        for f in r["findings"]:
            src = f" src={short(f['source'], 50)}" if f.get("source") else ""
            lines.append(f"{f['file']}:{f['line']} {f['severity'][0].upper()} {f['rule']}{src} | {short(f.get('guard') or '', 80)}")
    return "\n".join(lines) if lines else "OK"


SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def _sarif_uri(file: str) -> str:
    """Repo-relative URI when possible (code scanning ignores absolute paths, e.g. from --diff)."""
    p = Path(file)
    if p.is_absolute():
        try:
            p = p.resolve().relative_to(Path.cwd().resolve())
        except ValueError:
            pass
    return p.as_posix()


def render_sarif(results: list[dict], tool_version: str = "0.1.0") -> dict:
    """SARIF 2.1.0 for GitHub code scanning and IDEs."""
    rules: dict[str, dict] = {}
    sarif_results = []
    for r in results:
        for f in r["findings"]:
            rules.setdefault(f["rule"], {
                "id": f["rule"],
                "name": f["rule"].title().replace("_", ""),
                "shortDescription": {"text": f["rule"].replace("_", " ").lower()},
                "fullDescription": {"text": f.get("reason") or f["rule"]},
                "defaultConfiguration": {"level": SARIF_LEVEL[f["severity"]]},
                "properties": {"tags": [t for t in (f.get("module"), f.get("language")) if t]},
            })
            msg = " | ".join(f"{k}: {f[k]}" for k in WHY_FIELDS if f.get(k))
            sarif_results.append({
                "ruleId": f["rule"],
                "level": SARIF_LEVEL[f["severity"]],
                "message": {"text": msg},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(f["file"])},
                    "region": {"startLine": f["line"]},
                }}],
                "properties": {"confidence": f["confidence"], "engine": f["engine"]},
            })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "vetgate", "version": tool_version, "rules": list(rules.values())}},
            "results": sarif_results,
        }],
    }
