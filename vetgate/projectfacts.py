"""Repo-wide "is this control mounted anywhere" facts, so absence rules stay quiet on apps that configure it once.

CSRF validation, security headers and similar controls are usually registered in one startup file while the
controllers / routes live elsewhere. The single-file rules therefore report an absence only when this module can
prove, from one bounded walk of the project (cached per root), that no file mentions the control at all.
Overrun, unreadable tree or no git checkout around the file: every fact answers "present" (the rule stays quiet)."""
import os
import re
import time
from pathlib import Path

from .globallimit import _is_link, project_root

CODE_EXTS = {".cs", ".cshtml", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".php", ".config", ".conf", ".json", ".htaccess",
             ".yml", ".yaml"}
SKIP_DIRS = {"node_modules", "vendor", ".git", "bin", "obj", "dist", "build", ".next", "test", "tests", "__tests__",
             "spec", "fixtures", "storage", "cache", "coverage", "docs", ".github", "wwwroot", "bower_components"}
MAX_ENTRIES = 60000
TIME_BUDGET = 4.0
MAX_BYTES = 600_000

# fact name -> (file suffixes it is searched in, regex). A bare mention counts: the bias is "quiet".
FACTS: dict[str, tuple[set[str], re.Pattern]] = {
    "cs_antiforgery_global": ({".cs"}, re.compile(r"AutoValidateAntiforgery|Filters\.Add\([^;]{0,120}?[Aa]nti[Ff]orgery|"
                                                  r"AddAntiforgery|ValidateAntiForgeryTokenOnAllPosts|AntiForgeryFilter")),
    "js_csrf": ({".js", ".mjs", ".cjs", ".ts", ".tsx", ".json"}, re.compile(r"(?i)csrf|xsrf|csurf|lusca|antiforgery")),
    "js_samesite": ({".js", ".mjs", ".cjs", ".ts", ".tsx"},
                    re.compile(r"(?i)sameSite['\"]?\s*:\s*['\"]?(?:strict|lax|true)|SameSite=(?:Strict|Lax)")),
    "headers_xfo": ({".cs", ".cshtml", ".js", ".mjs", ".cjs", ".ts", ".config", ".conf", ".htaccess", ".json", ".yml",
                     ".yaml", ".php"},
                    re.compile(r"(?i)x-frame-options|frame-ancestors|frameguard|helmet|\bUseXfo\b|nwebsec|lusca|"
                               r"XFrameOptions|\bxfo\b|Header\s+(?:always\s+)?(?:set|append)\s+X-Frame")),
    "headers_hsts": ({".cs", ".cshtml", ".js", ".mjs", ".cjs", ".ts", ".config", ".conf", ".htaccess", ".json", ".yml",
                      ".yaml", ".php"},
                     re.compile(r"(?i)strict-transport-security|\bhsts\b|\bUseHsts\b|\bAddHsts\b|helmet|nwebsec|lusca|"
                                r"HttpStrictTransportSecurity")),
}
_cache: dict[str, dict[str, bool] | None] = {}
_walk_allowed = True


def set_scope(options) -> None:
    """Called by each language pack's analyze(). The hook (options["scope"] == "diff") and `--diff` / `--files-from`
    (options["project_walk"] is False) analyze only the touched file: the project walk is off. Full scans and the
    pre-commit gate (`--project-walk`) leave it on."""
    global _walk_allowed
    _walk_allowed = not (options and (options.get("scope") == "diff" or options.get("project_walk") is False))


def walk_allowed() -> bool:
    return _walk_allowed


def _walk(root: Path) -> dict[str, bool] | None:
    try:
        root_real = root.resolve()
    except OSError:
        return None
    found = {k: False for k in FACTS}
    deadline = time.monotonic() + TIME_BUDGET
    seen = 0
    visited: set[str] = set()
    stack = [root_real]
    while stack:
        d = stack.pop()
        try:
            real = d.resolve()
            if real in visited or (real != root_real and root_real not in real.parents):
                continue
            visited.add(real)
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            while True:
                try:
                    e = next(it)
                except StopIteration:
                    break
                except OSError:
                    break
                seen += 1
                if seen > MAX_ENTRIES or time.monotonic() > deadline:
                    return None
                try:
                    if _is_link(e):
                        continue
                    name = e.name
                    if e.is_dir(follow_symlinks=False):
                        if name not in SKIP_DIRS and not (name.startswith(".") and name != ".platform"):
                            stack.append(Path(e.path))
                        continue
                    suffix = Path(name).suffix.lower() or (name.lower() if name.startswith(".") else "")
                    if suffix not in CODE_EXTS or name.lower().endswith((".min.js", ".d.ts")):
                        continue
                    if e.stat(follow_symlinks=False).st_size > MAX_BYTES:
                        continue
                    wanted = [k for k, (sfx, _) in FACTS.items() if not found[k] and suffix in sfx]
                    if not wanted:
                        continue
                    with open(e.path, encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                    for k in wanted:
                        if FACTS[k][1].search(text):
                            found[k] = True
                except OSError:
                    continue
        if all(found.values()):
            break
    return found


def has_fact(path, fact: str, local_config: bool = False) -> bool:
    """True when some file below the project root of `path` matches the fact. Unknown (overrun, no path): True.

    Hook / `--diff` scope: no walk. The rule stays silent (True) unless the touched file is itself the config file the
    rule evaluates (`local_config`): then the file-local check the caller already did decides (False = absent)."""
    if not _walk_allowed:
        return not local_config
    if path is None:
        return True
    root = project_root(Path(path))
    if not (root / ".git").exists():
        return True  # no git checkout around the file: never walk an arbitrary directory (home, OneDrive, temp)
    key = str(root)
    if key not in _cache:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = _walk(root)
    facts = _cache[key]
    return True if facts is None else facts[fact]
