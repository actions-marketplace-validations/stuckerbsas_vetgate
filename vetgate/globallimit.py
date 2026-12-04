"""Repo-wide rate limiter detection, so AUTH_NO_RATE_LIMIT does not fire on apps that throttle globally.

The web heuristics look at one file at a time, but limiters are usually mounted once (ASP.NET `UseRateLimiter`,
Express `app.use(rateLimit(...))`, Laravel `throttle` middleware groups, nginx `limit_req`). This walks the project
once per root (cached) looking for those mounts in non-test source."""
import os
import re
import time
from pathlib import Path

EXTS = {".cs", ".js", ".mjs", ".cjs", ".ts", ".php", ".conf", ".json"}
SKIP_DIRS = {"node_modules", "vendor", ".git", "bin", "obj", "dist", "build", ".next", "test", "tests", "__tests__",
             "spec", "fixtures", "benchmark", "storage", "cache", "coverage", "docs", ".github"}
MARKERS = ("package.json", "composer.json", "artisan", "global.json", "nginx.conf")
# No limits by default: results matter more than speed. Set a number to cap the walk (the tests do); an overrun then
# answers "no limiter found".
MAX_ENTRIES = None  # every directory entry visited counts, matching or not
TIME_BUDGET = None  # seconds
MAX_BYTES = 600_000
# Registration calls only: a bare word in a comment, a doc string or a type name is not a mounted limiter.
GLOBAL_LIMIT_RE = re.compile(
    r"\bUseRateLimiter\s*\(|\bAddRateLimiter\s*\(|\bUse(?:Ip|Client)RateLimiting\s*\(|"
    r"\bAdd(?:Fixed|Sliding)Window\w*Limiter\s*\(|\bAddTokenBucketLimiter\s*\(|\bAddConcurrencyLimiter\s*\(|"
    r"\bRequireRateLimiting\s*\(|\"IpRateLimiting\"\s*:|"
    r"\buseGlobalGuards\s*\([^;]{0,80}?ThrottlerGuard|useClass\s*:\s*ThrottlerGuard|\bThrottlerModule\s*\.\s*forRoot(?:Async)?\s*\(|"
    r"\.register\s*\(\s*(?:require\s*\(\s*)?['\"]?@fastify/rate-limit|"
    r"['\"]throttle:[^'\"]*['\"]|\bthrottleApi\s*\(|\bRateLimiter::for\s*\(|"
    r"^[ \t]*limit_req[ \t]+zone=", re.M)
# JS/TS `.use(<limiter>)`: counts only with a rate-limit package imported in the same file.
JS_USE_RE = re.compile(r"\.use\s*\([^;\n]{0,80}?(?:rateLimit|rateLimiter|limiter|slowDown|throttle)\w*", re.I)
JS_IMPORT_RE = re.compile(r"(?:require\s*\(|\bfrom\s|\bimport\s*\()\s*['\"][^'\"]*(?:rate-?limit|slow-?down|limiter|throttl)", re.I)
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.S)
_LINE_COMMENT_RE = re.compile(r"(?<![:\"'\\])//[^\n]*")
_HASH_COMMENT_RE = re.compile(r"(?:^|(?<=\s))#[^\n]*", re.M)
_cache: dict[str, bool] = {}


def project_root(path: Path) -> Path:
    """Nearest ancestor holding .git; else the nearest one holding a project marker; else the file's directory."""
    start = path.resolve().parent
    best = None
    d = start
    for _ in range(8):
        if (d / ".git").exists():
            return d
        if best is None and (any((d / m).exists() for m in MARKERS) or any(True for _ in d.glob("*.sln"))):
            best = d
        if d.parent == d:
            break
        d = d.parent
    return best or start


def _strip_comments(text: str, suffix: str) -> str:
    if suffix in {".json"}:
        return text
    text = _BLOCK_COMMENT_RE.sub(" ", text) if suffix != ".conf" else text
    if suffix not in {".conf"}:
        text = _LINE_COMMENT_RE.sub("", text)
    if suffix in {".php", ".conf"}:
        text = _HASH_COMMENT_RE.sub("", text)
    return text


def _registers_limiter(text: str, suffix: str) -> bool:
    code = _strip_comments(text, suffix)
    if GLOBAL_LIMIT_RE.search(code):
        return True
    return suffix in {".js", ".mjs", ".cjs", ".ts"} and bool(JS_USE_RE.search(code) and JS_IMPORT_RE.search(code))


def _is_link(e) -> bool:
    """Symlink, or on Windows a junction / other reparse point."""
    try:
        if e.is_symlink():
            return True
        is_junction = getattr(e, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
        return bool(getattr(e.stat(follow_symlinks=False), "st_file_attributes", 0) & 0x400)
    except OSError:
        return True


def _scan(root: Path) -> bool:
    """Bounded walk below `root`: no links, each real dir once, capped entries and time. Overrun -> False."""
    try:
        root_real = root.resolve()
    except OSError:
        return False
    deadline = None if TIME_BUDGET is None else time.monotonic() + TIME_BUDGET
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
                if (MAX_ENTRIES is not None and seen > MAX_ENTRIES) or (deadline is not None and time.monotonic() > deadline):
                    return False
                try:
                    if _is_link(e):
                        continue
                    name = e.name
                    if e.is_dir(follow_symlinks=False):
                        if name not in SKIP_DIRS and not name.startswith("."):
                            stack.append(Path(e.path))
                        continue
                    suffix = Path(name).suffix.lower()
                    if suffix not in EXTS:
                        continue
                    if suffix == ".json" and not name.lower().startswith("appsettings"):
                        continue
                    if name.lower().endswith((".test.js", ".test.ts", ".spec.js", ".spec.ts", ".min.js")):
                        continue
                    if e.stat(follow_symlinks=False).st_size > MAX_BYTES:
                        continue
                    with open(e.path, encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                    if _registers_limiter(text, suffix):
                        return True
                except OSError:
                    continue
    return False


def has_global_limiter(path) -> bool:
    from .projectfacts import walk_allowed
    if not walk_allowed():
        return True  # hook / --diff: no project walk, a login endpoint alone is not proof of a missing limiter
    if path is None:
        return False
    root = project_root(Path(path))
    key = str(root)
    if key not in _cache:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = _scan(root)
    return _cache[key]
