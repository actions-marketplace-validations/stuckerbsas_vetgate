"""Is a file kept out of git? Two backends: git itself (preferred) and a .gitignore parser (no git repo / no git).

git_state(path) -> "tracked" | "ignored" | "not_ignored"
  tracked      the file is in the index (committed or staged): ignore rules no longer protect it
  ignored      untracked and matched by an ignore rule (git check-ignore, incl. nested .gitignore and negations)
  not_ignored  untracked and nothing ignores it: the next `git add .` commits it

The parser implements the git rules that matter here: nested .gitignore files, `!` negation (last match wins),
directory-only `dir/` patterns, anchored patterns, `*`, `?`, `[...]` and `**`, and "a file inside an ignored
directory cannot be re-included".
"""
import os
import re
from functools import lru_cache
from pathlib import Path

from . import gitsafe

# Repositories git may be run in (normalized top-level paths). None = no restriction (library use). The CLI sets it
# from the scan targets; a file inside a nested repository (a cloned third-party repo, a vendored checkout) whose
# top-level is not trusted is answered by the .gitignore parser, never by running git inside that repository.
_trusted: set[str] | None = None


def _norm(p) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


def trust_roots(targets) -> None:
    """Allow git only in the repositories that hold the scan targets (call once per CLI run)."""
    global _trusted
    tops = set()
    for t in targets:
        top = gitsafe.toplevel(Path(t)) if Path(t).exists() else None
        if top is not None:
            tops.add(_norm(top))
    _trusted = tops
    _in_git_repo.cache_clear()
    _dir_state.cache_clear()


def reset_trust() -> None:
    global _trusted
    _trusted = None
    _in_git_repo.cache_clear()
    _dir_state.cache_clear()


def nearest_repo(path: Path) -> Path | None:
    """Closest ancestor (or the directory itself) holding a `.git` entry; pure filesystem, no git."""
    d = Path(os.path.abspath(path))
    for cand in (d, *d.parents):
        if (cand / ".git").exists():
            return cand
    return None


def _git_allowed(directory: Path) -> bool:
    if _trusted is None:
        return True
    repo = nearest_repo(directory)
    return repo is not None and _norm(repo) in _trusted


def _run_git(cwd: Path, *args: str) -> int | None:
    """Exit code of a read-only (hardened) git command, or None when git is missing / timed out."""
    res = gitsafe.run(cwd, *args)
    return None if res is None else res.returncode


@lru_cache(maxsize=512)
def _in_git_repo(directory: str) -> bool:
    return _git_allowed(Path(directory)) and _run_git(Path(directory), "rev-parse", "--is-inside-work-tree") == 0


def git_state(path: Path) -> tuple[str, str]:
    """(state, backend) where backend is "git" or "gitignore-parser"."""
    path = Path(os.path.abspath(path))
    d = path.parent
    if d.is_dir() and _in_git_repo(str(d)):
        tracked = _run_git(d, "ls-files", "--error-unmatch", "--", path.name)
        if tracked == 0:
            return "tracked", "git"
        ignored = _run_git(d, "check-ignore", "-q", "--", path.name)
        if ignored == 0:
            return "ignored", "git"
        if ignored == 1:
            return "not_ignored", "git"
    root = nearest_repo(d) if not _git_allowed(d) else None
    return ("ignored" if is_ignored_by_files(path, root) else "not_ignored"), "gitignore-parser"


@lru_cache(maxsize=1024)
def _dir_state(directory: str) -> bool:
    path = Path(directory)
    d = path.parent
    if d.is_dir() and _in_git_repo(str(d)):
        ignored = _run_git(d, "check-ignore", "-q", "--", path.name)
        if ignored == 0:
            res = gitsafe.run(d, "ls-files", "--", path.name)  # tracked content is never "ignored"
            return not (res is not None and res.returncode == 0 and res.stdout.strip())
        if ignored == 1:
            return False
    if nearest_repo(d) is not None:
        return False  # inside a repository git was not asked about (nested repo, git missing): tracked content
        #               cannot be ruled out, so the directory is scanned
    return is_ignored_by_files(path, None, is_dir=True)


def dir_ignored(path: Path) -> bool:
    """True when git (hardened check-ignore) ignores the directory and nothing in it is tracked. Outside any git
    repository the .gitignore parser decides; inside a repository git cannot be used for, the answer is False."""
    return _dir_state(os.path.abspath(path))


# ------------------------------------------------------------------ .gitignore parser

def _glob_to_regex(glob: str) -> str:
    out, i, n = [], 0, len(glob)
    while i < n:
        c = glob[i]
        if c == "*":
            if glob.startswith("**", i):
                if glob.startswith("**/", i):
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "[":
            j = glob.find("]", i + 1)
            if j == -1:
                out.append(re.escape(c))
            else:
                body = glob[i + 1:j].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = j
        elif c == "\\" and i + 1 < n:
            i += 1
            out.append(re.escape(glob[i]))
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


class Rule:
    __slots__ = ("negate", "dir_only", "regex", "line", "pattern")

    def __init__(self, pattern: str, line: int):
        self.pattern = pattern
        self.line = line
        self.negate = pattern.startswith("!")
        p = pattern[1:] if self.negate else pattern
        if p.startswith("\\!") or p.startswith("\\#"):
            p = p[1:]
        self.dir_only = p.endswith("/")
        p = p.rstrip("/")
        anchored = "/" in p
        p = p.lstrip("/")
        rx = _glob_to_regex(p)
        self.regex = re.compile(("^" if anchored else "^(?:.*/)?") + rx + "$")

    def matches(self, rel: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        return bool(self.regex.match(rel))


def parse_gitignore(text: str) -> list[Rule]:
    rules = []
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.rstrip("\r")
        # trailing spaces are ignored unless escaped
        stripped = re.sub(r"(?<!\\)\s+$", "", line)
        if not stripped or stripped.startswith("#"):
            continue
        rules.append(Rule(stripped, i))
    return rules


@lru_cache(maxsize=2048)
def _rules_for_dir(directory: str) -> tuple[Rule, ...]:
    f = Path(directory) / ".gitignore"
    try:
        return tuple(parse_gitignore(f.read_text(encoding="utf-8", errors="ignore"))) if f.is_file() else ()
    except OSError:
        return ()


def _ignore_root(path: Path, root: Path | None) -> Path:
    """Highest directory whose .gitignore applies: `root`, else the nearest ancestor holding .git, else the drive."""
    if root is not None:
        return Path(os.path.abspath(root))
    for d in path.parents:
        if (d / ".git").exists():
            return d
    return Path(path.anchor) if path.anchor else path.parents[-1]


def match_rule(path: Path, is_dir: bool, root: Path | None = None) -> tuple[bool, Rule | None, Path | None]:
    """(ignored, deciding rule, .gitignore dir) for one path, without the parent-directory check."""
    path = Path(os.path.abspath(path))
    top = _ignore_root(path, root)
    dirs = [d for d in reversed(path.parents) if d == top or d.is_relative_to(top)]
    result, rule_hit, where = False, None, None
    for d in dirs:
        rules = _rules_for_dir(str(d))
        if not rules:
            continue
        rel = path.relative_to(d).as_posix()
        for r in rules:
            if r.matches(rel, is_dir):
                result, rule_hit, where = not r.negate, r, d
    return result, rule_hit, where


def is_ignored_by_files(path: Path, root: Path | None = None, is_dir: bool = False) -> bool:
    """git semantics from .gitignore files only (no global excludes): a parent directory that is ignored wins."""
    path = Path(os.path.abspath(path))
    top = _ignore_root(path, root)
    chain = [d for d in reversed(path.parents) if d != top and d.is_relative_to(top)]
    for d in chain:
        if match_rule(d, True, top)[0]:
            return True
    return match_rule(path, is_dir, top)[0]
