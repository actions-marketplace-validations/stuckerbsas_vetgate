"""Manifest and lockfile discovery + parsing for the deps focus (NuGet, npm, Packagist).

Every parser returns `Package` records with the 1-based line of the package in its file. Versions that are not
exact (ranges, floating `1.*`, `$(Var)`, git / file / workspace references) are skipped and counted, never guessed.
"""
import json
import os
import re
from urllib.parse import urlsplit

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from ..core import AGENT_COPY_DIRS, IGNORED_DIRS

SKIP_DIRS = (IGNORED_DIRS | AGENT_COPY_DIRS | {".vite", "site-packages", ".tox", ".nox", ".mypy_cache",
                                               ".pytest_cache", ".gradle", "packages_cache"}) - {"Migrations"}
LOCK_NAMES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock",
              "packages.lock.json"}
MANIFEST_NAMES = {"package.json", "composer.json", "packages.config", "Directory.Packages.props",
                  "pyproject.toml", "poetry.lock", "uv.lock"}
REQUIREMENTS_RE = re.compile(r"(?i)^requirements[\w.-]*\.txt$")
PUBLIC_PYPI = ("https://pypi.org/", "https://files.pythonhosted.org/")
PY_DEV_RE = re.compile(r"(?i)dev|test|lint|doc|type|check|ci\b")
PUBLIC_NPM_HOSTS = ("https://registry.npmjs.org/", "https://registry.yarnpkg.com/", "https://registry.npmmirror.com/")
EXACT_RE = re.compile(r"^v?\d+(?:\.\d+){0,3}(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
PY_EXACT_RE = re.compile(r"(?i)^\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?(?:\+[\w.]+)?$")
# Composer dist / source / repository hosts that are public (the domain itself or a subdomain of it).
# repo.packagist.com is Private Packagist: not public.
PUBLIC_COMPOSER_DOMAINS = ("packagist.org", "github.com", "gitlab.com", "bitbucket.org")
COMPOSER_PLATFORM_RE = re.compile(r"^(?:php|php-64bit|hhvm|composer|composer-plugin-api|composer-runtime-api|ext-.+|lib-.+)$")


@dataclass
class Package:
    ecosystem: str      # OSV ecosystem: NuGet, npm, Packagist
    name: str
    version: str
    file: Path
    line: int
    dev: bool = False
    lockfile: bool = False


@dataclass
class ParseResult:
    packages: list
    skipped: int = 0            # entries without an exact version (ranges, floating, git, private...)
    error: str | None = None
    unpinned: list = field(default_factory=list)   # Unpinned records (DEPENDENCY_UNPINNED, offline)
    private: set = field(default_factory=set)      # (ecosystem, name) from a private source: never sent, anywhere


@dataclass
class Unpinned:
    ecosystem: str
    name: str
    spec: str
    file: Path
    line: int
    dev: bool = False


def is_manifest(path: Path) -> bool:
    n = path.name
    return (n in LOCK_NAMES or n in MANIFEST_NAMES or bool(REQUIREMENTS_RE.match(n))
            or path.suffix.lower() in {".csproj", ".fsproj", ".vbproj"})


def discover(targets: list[Path]) -> list[Path]:
    """Manifests under the targets. Skip dirs are matched relative to each directory target (as expand_targets)."""
    out = []
    for t in targets:
        if t.is_file():
            if is_manifest(t):
                out.append(t)
        elif t.is_dir():
            for dirpath, dirnames, filenames in os.walk(t):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]  # prune node_modules etc. early
                out.extend(Path(dirpath) / n for n in filenames if is_manifest(Path(n)))
    return sorted(set(out))


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _exact(version: str) -> str | None:
    v = (version or "").strip()
    if v.startswith("[") and v.endswith("]") and "," not in v:  # NuGet exact pin [1.2.3]
        v = v[1:-1].strip()
    if v.startswith("="):
        v = v.lstrip("=").strip()
    return v if EXACT_RE.match(v) else None


def _norm(version: str) -> str:
    return version[1:] if version[:1] in "vV" else version


class _Lines:
    """Find the line of a key in a text file; each hit is consumed so two packages never share a line."""

    def __init__(self, text: str):
        self.lines = text.splitlines()
        self.used: set[int] = set()

    def find(self, pattern: re.Pattern, start: int = 0, near: str | None = None, window: int = 12) -> int:
        for i in range(start, len(self.lines)):
            if i in self.used or not pattern.search(self.lines[i]):
                continue
            if near and not any(near in ln for ln in self.lines[i:i + window]):
                continue
            self.used.add(i)
            return i + 1
        return 0

    def key(self, key: str, near: str | None = None) -> int:
        return self.find(re.compile(r'"' + re.escape(key) + r'"\s*:'), near=near)


# ------------------------------------------------------------------ NuGet

def _xml_items(text: str, tag: str) -> list[tuple[dict, int]]:
    """(attributes incl. child elements, line) for every <tag ...> element, using a regex pass for line numbers."""
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("DTDs are not accepted")
    try:
        root = ET.fromstring(re.sub(r'\sxmlns="[^"]+"', "", text, count=1))
    except ET.ParseError as e:
        raise ValueError(f"invalid XML: {e}") from None
    lines = _Lines(text)
    out = []
    for el in root.iter(tag):
        attrs = {k.lower(): v for k, v in el.attrib.items()}
        for child in el:
            if child.text and child.tag.lower() not in attrs:
                attrs[child.tag.lower()] = child.text.strip()
        name = attrs.get("include") or attrs.get("update") or attrs.get("id") or ""
        pat = re.compile(r"<" + tag + r"\b[^>]*\b(?:Include|Update|id)\s*=\s*\"" + re.escape(name) + "\"", re.I)
        out.append((attrs, lines.find(pat)))
    return out


def _central_props(csproj: Path, stop: Path | None) -> Path | None:
    d = csproj.resolve().parent
    stop = stop.resolve() if stop is not None else None
    while True:
        cand = d / "Directory.Packages.props"
        if cand.is_file():
            return cand
        if d.parent == d or (stop is not None and d == stop):
            return None
        d = d.parent


def _is_test_project(path: Path, text: str) -> bool:
    return bool(re.search(r"(?i)test", path.stem)) and (
        "Microsoft.NET.Test.Sdk" in text or "<IsTestProject>true" in text or re.search(r"(?i)\.tests?$", path.stem))


def parse_props(path: Path) -> dict[str, tuple[str, int]]:
    """Directory.Packages.props: lower-case package id -> (version, line)."""
    out = {}
    for attrs, line in _xml_items(_read(path), "PackageVersion"):
        name = attrs.get("include") or attrs.get("update")
        if name:
            out[name.lower()] = (attrs.get("version", ""), line)
    return out


def parse_csproj(path: Path, stop: Path | None = None) -> ParseResult:
    text = _read(path)
    dev = _is_test_project(path, text)
    props_path = _central_props(path, stop)
    central = parse_props(props_path) if props_path else {}
    pkgs, skipped, unpinned = [], 0, []
    for attrs, line in _xml_items(text, "PackageReference"):
        name = attrs.get("include") or attrs.get("update")
        if not name or attrs.get("update") and not attrs.get("include"):
            continue
        version = attrs.get("versionoverride") or attrs.get("version")
        file, ln = path, line
        if not version and name.lower() in central:
            version, ln = central[name.lower()]
            file = props_path
        exact = _exact(version or "")
        if not exact:
            skipped += 1
            if version and nuget_open(version):
                unpinned.append(Unpinned("NuGet", name, version, file, ln or 1, dev))
            continue
        pkgs.append(Package("NuGet", name, _norm(exact), file, ln or 1, dev))
    return ParseResult(pkgs, skipped, unpinned=unpinned)


def nuget_open(version: str) -> bool:
    """Floating (`*`, `1.*`, `1.0.*-*`) or a range without an upper bound (`[1.0,)`, `(1.0,)`)."""
    v = version.strip()
    return "*" in v or bool(re.match(r"^[\[(][^,]*,\s*\)$", v))


def parse_packages_config(path: Path) -> ParseResult:
    pkgs, skipped = [], 0
    for attrs, line in _xml_items(_read(path), "package"):
        exact = _exact(attrs.get("version", ""))
        if not attrs.get("id") or not exact:
            skipped += 1
            continue
        pkgs.append(Package("NuGet", attrs["id"], _norm(exact), path, line or 1,
                            attrs.get("developmentdependency", "").lower() == "true"))
    return ParseResult(pkgs, skipped)


def parse_nuget_lock(path: Path) -> ParseResult:
    text = _read(path)
    data = json.loads(text)
    lines = _Lines(text)
    pkgs, seen, skipped = [], set(), 0
    dev = _is_test_project(path.parent, "") or bool(re.search(r"(?i)\.tests?$", path.parent.name))
    for framework in (data.get("dependencies") or {}).values():
        for name, entry in (framework or {}).items():
            if not isinstance(entry, dict) or entry.get("type") == "Project":
                continue
            exact = _exact(entry.get("resolved", ""))
            if not exact:
                skipped += 1
                continue
            if (name.lower(), exact) in seen:
                continue
            seen.add((name.lower(), exact))
            ln = lines.key(name, near=f'"{exact}"') or lines.key(name)
            pkgs.append(Package("NuGet", name, _norm(exact), path, ln or 1, dev, lockfile=True))
    return ParseResult(pkgs, skipped)


# ------------------------------------------------------------------ npm

def _public_npm(entry: dict) -> bool:
    resolved = entry.get("resolved")
    return not resolved or (isinstance(resolved, str) and resolved.startswith(PUBLIC_NPM_HOSTS))


def _npm_direct(dir_: Path) -> tuple[set[str], set[str]]:
    """(prod names, dev names) declared directly in package.json next to a lockfile."""
    pj = dir_ / "package.json"
    try:
        data = json.loads(_read(pj)) if pj.is_file() else {}
    except (OSError, ValueError):
        data = {}
    prod = set()
    for k in ("dependencies", "optionalDependencies", "peerDependencies"):
        prod |= set((data.get(k) or {}) if isinstance(data.get(k), dict) else {})
    dev = set(data.get("devDependencies") or {}) if isinstance(data.get("devDependencies"), dict) else set()
    return prod, dev - prod


def parse_package_lock(path: Path) -> ParseResult:
    text = _read(path)
    data = json.loads(text)
    lines = _Lines(text)
    pkgs, skipped, private = [], 0, set()
    if isinstance(data.get("packages"), dict):  # lockfile v2 / v3
        for key, entry in data["packages"].items():
            if not key or not isinstance(entry, dict) or "node_modules/" not in key:
                continue  # root project and workspace folders are never sent
            name = entry.get("name") or key.rsplit("node_modules/", 1)[1]
            exact = _exact(entry.get("version", ""))
            if not _public_npm(entry):
                private.add(("npm", name))
                continue
            if entry.get("link") or not exact:
                skipped += 1
                continue
            pkgs.append(Package("npm", name, exact, path, lines.key(key) or 1,
                                bool(entry.get("dev")), lockfile=True))  # devOptional can ship: prod
        return ParseResult(pkgs, skipped, private=private)

    def walk(deps: dict):  # lockfile v1: nested "dependencies"
        nonlocal skipped
        for name, entry in (deps or {}).items():
            if not isinstance(entry, dict):
                continue
            exact = _exact(entry.get("version", ""))
            if not _public_npm(entry):
                private.add(("npm", name))
            elif not exact:
                skipped += 1
            else:
                pkgs.append(Package("npm", name, exact, path, lines.key(name, near=f'"{exact}"') or 1,
                                    bool(entry.get("dev")), lockfile=True))
            walk(entry.get("dependencies"))
    walk(data.get("dependencies"))
    return ParseResult(pkgs, skipped, private=private)


def _split_spec(spec: str) -> tuple[str, str]:
    """'@scope/name@^1.0' -> ('@scope/name', '^1.0')."""
    spec = spec.strip().strip('"').strip("'")
    at = spec.find("@", 1)
    return (spec, "") if at < 0 else (spec[:at], spec[at + 1:])


def parse_yarn_lock(path: Path) -> ParseResult:
    """yarn v1 (`version "1.2.3"`) and berry (`version: 1.2.3`) lockfiles; one package per entry header line."""
    text = _read(path)
    _, dev = _npm_direct(path.parent)
    pkgs, skipped, private_names = [], 0, set()
    blocks, cur = [], None
    for i, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" ") and raw.rstrip().endswith(":"):
            name, rng = _split_spec(raw.rstrip()[:-1].split(",")[0])
            cur = {"name": name, "range": rng, "line": i}
            blocks.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r'^\s+(version|resolved):?\s+"?([^"\s]+)"?\s*$', raw)
        if m:
            cur.setdefault(m.group(1), m.group(2))
    for b in blocks:
        if b["name"] == "__metadata":
            continue
        resolved = b.get("resolved", "")
        exact = _exact(b.get("version", ""))
        private = resolved.startswith("http") and not resolved.startswith(PUBLIC_NPM_HOSTS)
        local = b["range"].startswith(("workspace:", "link:", "file:", "portal:", "patch:", "git", "github:"))             or b.get("version", "").startswith("0.0.0-use.local")
        if private:
            private_names.add(("npm", b["name"]))
            continue
        if not exact or local:
            skipped += 1
            continue
        pkgs.append(Package("npm", b["name"], exact, path, b["line"], b["name"] in dev, lockfile=True))
    return ParseResult(pkgs, skipped, private=private_names)


PNPM_KEY_RE = re.compile(r"^  ['\"]?/?((?:@[^/@'\"]+/)?[^/@'\"(]+)[@/]([^:'\"(]+)(?:\([^:]*\))?['\"]?:\s*$")


PNPM_TARBALL_RE = re.compile(r"tarball:\s*['\"]?([^,}\s'\"]+)")
PNPM_LOCAL_RE = re.compile(r"(?:^|[{,\s])(?:type:\s*['\"]?(?:git|directory)\b|directory:|commit:)")


def _pnpm_private(resolution: str) -> bool:
    """A pnpm `resolution` (inline `{...}` or the joined block lines) that is not the public npm registry:
    a tarball on another host, or a git / directory / commit resolution."""
    m = PNPM_TARBALL_RE.search(resolution)
    if m and not m.group(1).startswith(PUBLIC_NPM_HOSTS):
        return True
    return bool(PNPM_LOCAL_RE.search(resolution))


def parse_pnpm_lock(path: Path) -> ParseResult:
    text = _read(path)
    prod, dev = _npm_direct(path.parent)
    pkgs, skipped, private = [], 0, set()
    section = None
    cur, res_indent, res_text = None, None, ""

    def close_resolution():
        nonlocal cur, res_indent, res_text
        if cur is not None and res_indent is not None and _pnpm_private(res_text):
            pkgs.remove(cur)
            private.add(("npm", cur.name))
            cur = None
        res_indent, res_text = None, ""

    for i, raw in enumerate(text.splitlines(), start=1):
        indent = len(raw) - len(raw.lstrip(" "))
        if res_indent is not None and raw.strip() and indent <= res_indent:
            close_resolution()
        if raw and not raw.startswith((" ", "#")):
            section = raw.split(":")[0].strip()
            cur = None
            continue
        if section != "packages":
            continue
        m = PNPM_KEY_RE.match(raw)
        if m:
            exact = _exact(m.group(2))
            if not exact:
                skipped += 1
                cur = None
                continue
            cur = Package("npm", m.group(1), exact, path, i, m.group(1) in dev, lockfile=True)
            pkgs.append(cur)
            continue
        if cur is None:
            continue
        s = raw.strip()
        if res_indent is not None:
            res_text += " " + s
        elif s.startswith("resolution:"):
            res_indent, res_text = indent, s[len("resolution:"):]
            if res_text.strip().startswith("{"):
                close_resolution()  # inline mapping: complete on this line
        elif s == "dev: true":
            cur.dev = True
        elif s == "dev: false":
            cur.dev = False
    close_resolution()
    return ParseResult(pkgs, skipped, private=private)


def parse_package_json(path: Path) -> ParseResult:
    """Only exact versions; ranges (^, ~, >=, *, tags, git/file urls) are skipped because the resolved version
    is unknown without a lockfile."""
    text = _read(path)
    data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict):
        return ParseResult([], 0)
    lines = _Lines(text)
    pkgs, skipped, unpinned = [], 0, []
    for section, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            exact = _exact(spec) if isinstance(spec, str) else None
            if not exact:
                skipped += 1
                if isinstance(spec, str) and npm_open(spec):
                    unpinned.append(Unpinned("npm", name, spec, path, lines.key(name) or 1, dev))
                continue
            pkgs.append(Package("npm", name, _norm(exact), path, lines.key(name) or 1, dev))
    return ParseResult(pkgs, skipped, unpinned=unpinned)


def npm_open(spec: str) -> bool:
    """Any version at all: `*`, `latest`, `x`, empty, or `>=` / `>` without an upper bound."""
    s = spec.strip()
    if s.lower() in {"", "*", "x", "latest"}:
        return True
    return s.startswith(">") and "<" not in s and "||" not in s and " - " not in s


# ------------------------------------------------------------------ Composer

def _host(url: str) -> str | None:
    """Host of an https/http/ssh URL or an scp-style `git@host:org/repo.git`; None for local paths."""
    u = (url or "").strip()
    m = re.match(r"^[\w.-]+@([\w.-]+):(?!//)", u)
    if m:
        return m.group(1).lower()
    if "://" not in u:
        return None
    try:
        return (urlsplit(u).hostname or "").lower() or None
    except ValueError:
        return None


def public_composer_url(url: str) -> bool:
    host = _host(url)
    return bool(host) and any(host == d or host.endswith("." + d) for d in PUBLIC_COMPOSER_DOMAINS)


def _composer_entry_private(entry: dict) -> bool:
    """A composer.lock package installed from a path, or whose dist / source URL is not on a public host."""
    if str(entry.get("type", "")).lower() == "path":
        return True
    for key in ("dist", "source"):
        ref = entry.get(key)
        if not isinstance(ref, dict):
            continue
        if str(ref.get("type", "")).lower() == "path":
            return True
        url = ref.get("url")
        if isinstance(url, str) and url and not public_composer_url(url):
            return True
    return False


def composer_repositories(data: dict, base: Path) -> tuple[bool, set[str]]:
    """(a private repository is declared, package names provided by `path` repositories) from composer.json.
    Private: packagist.org disabled, any `path` / `artifact` repository, or a vcs / git / composer repository on a
    non-public host."""
    repos = data.get("repositories") if isinstance(data, dict) else None
    items = list(repos.values()) if isinstance(repos, dict) else repos if isinstance(repos, list) else []
    private, path_names = False, set()
    for r in items:
        if r is False or (isinstance(r, dict) and r.get("packagist.org") is False) or \
                (isinstance(r, dict) and r.get("packagist") is False):
            private = True
            continue
        if not isinstance(r, dict):
            continue
        kind = str(r.get("type", "")).lower()
        url = r.get("url") if isinstance(r.get("url"), str) else ""
        if kind in {"path", "artifact"}:
            private = True
            if kind == "path" and url:
                try:
                    for d in base.glob(url) if not Path(url).is_absolute() else [Path(url)]:
                        cj = d / "composer.json"
                        if cj.is_file():
                            name = json.loads(_read(cj)).get("name")
                            if isinstance(name, str):
                                path_names.add(name.lower())
                except (OSError, ValueError, AttributeError, NotImplementedError):
                    pass
        elif kind in {"vcs", "git", "github", "gitlab", "bitbucket", "composer", "hg", "svn", "fossil", "perforce"}:
            if url and not public_composer_url(url):
                private = True
    return private, path_names


def parse_composer_lock(path: Path) -> ParseResult:
    text = _read(path)
    data = json.loads(text)
    lines = _Lines(text)
    pkgs, skipped, private = [], 0, set()
    try:
        cj = json.loads(_read(path.parent / "composer.json")) if (path.parent / "composer.json").is_file() else {}
    except (OSError, ValueError):
        cj = {}
    _, path_names = composer_repositories(cj, path.parent)
    for section, dev in (("packages", False), ("packages-dev", True)):
        for entry in data.get(section) or []:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = entry["name"].lower()
            if _composer_entry_private(entry) or name in path_names:
                private.add(("Packagist", name))
                continue
            exact = _exact(entry.get("version", ""))
            if not exact:
                skipped += 1  # dev-master, branches
                continue
            ln = lines.find(re.compile(r'"name"\s*:\s*"' + re.escape(entry["name"]) + '"'))
            pkgs.append(Package("Packagist", name, _norm(exact), path, ln or 1, dev, lockfile=True))
    return ParseResult(pkgs, skipped, private=private)


def parse_composer_json(path: Path) -> ParseResult:
    """Without a lock the source of each package is unknown: when composer.json declares a private repository,
    every package of the file is treated as private (never sent)."""
    text = _read(path)
    data = json.loads(text) if text.strip() else {}
    lines = _Lines(text)
    pkgs, skipped, unpinned, private = [], 0, [], set()
    has_private, path_names = composer_repositories(data, path.parent)
    for section, dev in (("require", False), ("require-dev", True)):
        deps = data.get(section) if isinstance(data, dict) else None
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if COMPOSER_PLATFORM_RE.match(name.lower()) or "/" not in name:
                continue
            exact = _exact(spec) if isinstance(spec, str) else None
            if has_private or name.lower() in path_names:
                private.add(("Packagist", name.lower()))  # DEPENDENCY_UNPINNED (offline) still applies below
                if exact:
                    continue
            if not exact:
                skipped += 1
                if isinstance(spec, str) and spec.strip().lower() in {"*", "", "dev-master", "dev-main"}:
                    unpinned.append(Unpinned("Packagist", name.lower(), spec, path, lines.key(name) or 1, dev))
                continue
            pkgs.append(Package("Packagist", name.lower(), _norm(exact), path, lines.key(name) or 1, dev))
    return ParseResult(pkgs, skipped, unpinned=unpinned, private=private)


# ------------------------------------------------------------------ PyPI

PEP508_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(\(?[^;]*?\)?)\s*(?:;.*)?$")


def py_name(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _pep508(req: str) -> tuple[str, str] | None:
    """'Django[argon2]>=4,<5 ; python_version>"3.8"' -> ('django', '>=4,<5'); None for URLs / direct refs."""
    if "@" in req.split(";")[0] or "://" in req:
        return None
    m = PEP508_RE.match(req)
    if not m:
        return None
    return py_name(m.group(1)), m.group(3).strip().strip("()").replace(" ", "")


def _py_pin(spec: str) -> str | None:
    m = re.fullmatch(r"===?([0-9][0-9A-Za-z.+!-]*)", spec)
    return m.group(1) if m and "*" not in m.group(1) else None


PUBLIC_PYPI_HOSTS = {"pypi.org", "files.pythonhosted.org", "pypi.python.org"}
REQ_OPTION_RE = re.compile(r"^(--index-url|--extra-index-url|--find-links|--no-index|-i|-f)(?:\s*=\s*|\s+|(?<=-[if]))?(\S*)")
REQ_INCLUDE_RE = re.compile(r"^(?:-r|--requirement|-c|--constraint)(?:\s*=\s*|\s+)?(\S+)")


def _req_lines(path: Path) -> list[tuple[int, str]]:
    out = []
    for i, raw in enumerate(_read(path).splitlines(), start=1):
        line = re.split(r"(?:^|\s)#", raw, 1)[0].strip().rstrip("\\").strip()
        if line:
            out.append((i, line))
    return out


def requirements_private_index(path: Path, _seen: set | None = None) -> str | None:
    """Why every package of a requirements file may come from a private index, or None.
    `--index-url` / `-i` not on pypi.org, any non-PyPI `--extra-index-url` (pip may pick a package from either index,
    so the names are possibly private), `--find-links` / `-f`, or `--no-index`. pip applies index options globally,
    so one in a file included with -r / -c counts too."""
    seen = _seen if _seen is not None else set()
    try:
        seen.add(path.resolve())
    except OSError:
        pass
    for inc in requirements_includes(path):
        try:
            if inc.is_file() and inc.resolve() not in seen:
                why = requirements_private_index(inc, seen)
                if why:
                    return why
        except OSError:
            continue
    for _, line in _req_lines(path):
        m = REQ_OPTION_RE.match(line)
        if not m:
            continue
        opt, val = m.group(1), m.group(2)
        if opt == "--no-index":
            return "--no-index"
        if opt in {"--find-links", "-f"}:
            return "--find-links"
        if _host(val) not in PUBLIC_PYPI_HOSTS:
            return "--extra-index-url" if opt == "--extra-index-url" else "--index-url"
    return None


def requirements_includes(path: Path) -> list[Path]:
    out = []
    for _, line in _req_lines(path):
        m = REQ_INCLUDE_RE.match(line)
        if m and "://" not in m.group(1):
            out.append((path.parent / m.group(1)))
    return out


def parse_requirements(path: Path, _seen: set | None = None) -> ParseResult:
    """Pinned `name==X` lines only; -r/-c/-e/options, URLs, paths and VCS references are skipped.
    A private index option (see requirements_private_index) makes every package of the file, and of the files it
    includes with -r / -c, private: never sent."""
    pkgs, skipped, unpinned, private = [], 0, [], set()
    dev = bool(PY_DEV_RE.search(path.stem.replace("requirements", "")))
    private_index = requirements_private_index(path)
    if private_index:
        seen = _seen if _seen is not None else {path.resolve()}
        for inc in requirements_includes(path):
            try:
                if inc.is_file() and inc.resolve() not in seen:
                    seen.add(inc.resolve())
                    sub = parse_requirements(inc, seen)
                    private |= {("PyPI", p.name) for p in sub.packages} | sub.private
                    private |= {("PyPI", u.name) for u in sub.unpinned}
            except (OSError, ValueError):
                pass
    for i, line in _req_lines(path):
        if line.startswith(("-", ".", "/")):
            continue
        parsed = _pep508(line)
        if parsed is None:
            skipped += 1
            continue
        name, spec = parsed
        pin = _py_pin(spec)
        if private_index:
            private.add(("PyPI", name))
        if pin and not private_index:
            pkgs.append(Package("PyPI", name, pin, path, i, dev))
        elif not pin:
            skipped += 1
            unpinned.append(Unpinned("PyPI", name, spec or "(any)", path, i, dev))
    return ParseResult(pkgs, skipped, unpinned=unpinned, private=private)


def _toml_line(lines: "_Lines", name: str) -> int:
    pat = re.compile(r"(?i)^\s*(?:\[\s*)?['\"]?" + re.escape(name).replace("\\-", "[-_.]") + r"(?![A-Za-z0-9_.-])")
    return lines.find(pat) or lines.find(re.compile(r"(?i)['\"]" + re.escape(name) + r"(?![A-Za-z0-9_.-])"))


def _pyproject_groups(data: dict) -> list[tuple[list, bool]]:
    """(PEP 508 strings or poetry tables, dev) per dependency group in a pyproject.toml."""
    groups = []
    proj = data.get("project") or {}
    groups.append((proj.get("dependencies") or [], False))
    for gname, reqs in (proj.get("optional-dependencies") or {}).items():
        groups.append((reqs or [], bool(PY_DEV_RE.search(gname))))
    for reqs in (data.get("dependency-groups") or {}).values():  # PEP 735 (uv)
        groups.append(([r for r in reqs or [] if isinstance(r, str)], True))
    uv = (data.get("tool") or {}).get("uv") or {}
    groups.append((uv.get("dev-dependencies") or [], True))
    poetry = (data.get("tool") or {}).get("poetry") or {}
    groups.append((poetry.get("dependencies") or {}, False))
    groups.append((poetry.get("dev-dependencies") or {}, True))
    for g in (poetry.get("group") or {}).values():
        groups.append(((g or {}).get("dependencies") or {}, True))
    return groups


def _poetry_spec(spec) -> str | None:
    if isinstance(spec, dict):
        if any(k in spec for k in ("git", "path", "url")):
            return None
        spec = spec.get("version", "")
    if not isinstance(spec, str):
        return None
    s = spec.strip()
    return s[2:].strip() if s.startswith("==") else (s if _exact(s) and not s.startswith(("v", "V")) else None)


def pyproject_direct(path: Path) -> tuple[set[str], set[str]]:
    """(prod, dev) normalized names declared in a pyproject.toml."""
    try:
        data = tomllib.loads(_read(path))
    except (OSError, ValueError):
        return set(), set()
    prod, dev = set(), set()
    for reqs, is_dev in _pyproject_groups(data):
        names = reqs.keys() if isinstance(reqs, dict) else [(_pep508(r) or ("",))[0] for r in reqs if isinstance(r, str)]
        (dev if is_dev else prod).update(py_name(n) for n in names if n and n.lower() != "python")
    return prod, dev - prod


def parse_pyproject(path: Path) -> ParseResult:
    """Exact pins only (`==X`, poetry `"X"`); ranges are the norm for libraries and are skipped, not flagged."""
    text = _read(path)
    data = tomllib.loads(text)
    lines = _Lines(text)
    pkgs, skipped = [], 0
    for reqs, dev in _pyproject_groups(data):
        items = reqs.items() if isinstance(reqs, dict) else [(r, None) for r in reqs if isinstance(r, str)]
        for key, val in items:
            if isinstance(reqs, dict):
                if key.lower() == "python":
                    continue
                name, pin = py_name(key), _poetry_spec(val)
            else:
                parsed = _pep508(key)
                name, pin = (parsed[0], _py_pin(parsed[1])) if parsed else ("", None)
            if not pin:
                skipped += 1
                continue
            pkgs.append(Package("PyPI", name, pin, path, _toml_line(lines, name) or 1, dev))
    return ParseResult(pkgs, skipped)


def _toml_packages(path: Path, lock: str) -> ParseResult:
    """poetry.lock / uv.lock `[[package]]` tables. Non-registry (root project, editable, git, path) and private
    index packages are never sent."""
    text = _read(path)
    data = tomllib.loads(text)
    lines = _Lines(text)
    _, direct_dev = pyproject_direct(path.parent / "pyproject.toml")
    pkgs, skipped = [], 0
    for entry in data.get("package") or []:
        name, version = entry.get("name"), entry.get("version")
        if not name or not version:
            continue
        src = entry.get("source") or {}
        if lock == "uv":
            registry = src.get("registry") if isinstance(src, dict) else None
            public = isinstance(registry, str) and registry.startswith(PUBLIC_PYPI)
        else:
            public = not src or (src.get("type") in (None, "pypi") or str(src.get("url", "")).startswith(PUBLIC_PYPI))
        exact = version if PY_EXACT_RE.match(version) else None
        if not public or not exact:
            skipped += 1
            continue
        if lock == "poetry":
            groups = entry.get("groups")
            dev = entry.get("category") == "dev" or (isinstance(groups, list) and "main" not in groups)
        else:
            dev = py_name(name) in direct_dev
        ln = lines.find(re.compile(r'^name\s*=\s*"' + re.escape(name) + '"'), near=f'"{version}"', window=3)
        pkgs.append(Package("PyPI", py_name(name), exact, path, ln or 1, dev, lockfile=True))
    return ParseResult(pkgs, skipped)


# ------------------------------------------------------------------ dispatch

def _lock_above(d: Path, names: tuple, stop: Path | None, levels: int = 6) -> bool:
    """A lockfile in `d` or an ancestor (workspaces / monorepos), up to `stop` (the git root) or `levels` up."""
    d = d.resolve()
    stop = stop.resolve() if stop is not None else None
    for _ in range(levels):
        if any((d / n).is_file() for n in names):
            return True
        if d.parent == d or (stop is not None and d == stop):
            return False
        d = d.parent
    return False


def parse(path: Path, stop: Path | None = None) -> ParseResult | None:
    """Parse one manifest. None when the file is superseded (package.json next to a lockfile, etc.)."""
    name, d = path.name, path.parent
    try:
        if path.suffix.lower() in {".csproj", ".fsproj", ".vbproj"}:
            return parse_csproj(path, stop)
        if name == "packages.config":
            return parse_packages_config(path)
        if name == "packages.lock.json":
            return parse_nuget_lock(path)
        if name in {"package-lock.json", "npm-shrinkwrap.json"}:
            if name == "package-lock.json" and (d / "npm-shrinkwrap.json").is_file():
                return None
            return parse_package_lock(path)
        if name == "yarn.lock":
            return parse_yarn_lock(path)
        if name == "pnpm-lock.yaml":
            return parse_pnpm_lock(path)
        if name == "package.json":
            if _lock_above(d, ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"), stop):
                return None
            return parse_package_json(path)
        if name == "composer.lock":
            return parse_composer_lock(path)
        if name == "composer.json":
            return None if _lock_above(d, ("composer.lock",), stop) else parse_composer_json(path)
        if name == "Directory.Packages.props":
            return None  # versions are attributed through the projects that reference them
        if REQUIREMENTS_RE.match(name):
            return parse_requirements(path)
        if name == "poetry.lock":
            return _toml_packages(path, "poetry")
        if name == "uv.lock":
            return _toml_packages(path, "uv")
        if name == "pyproject.toml":
            return None if _lock_above(d, ("poetry.lock", "uv.lock"), stop) else parse_pyproject(path)
    except (OSError, ValueError, AttributeError, TypeError, tomllib.TOMLDecodeError) as e:
        return ParseResult([], 0, f"{path.name}: cannot parse ({type(e).__name__})")
    return None
