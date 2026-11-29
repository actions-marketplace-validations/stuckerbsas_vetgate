"""`[deps]` options in .vetgate.toml and registry detection from .npmrc / .yarnrc.yml.

[deps]
private_packages = ["@acme/*", "Acme.*"]          # globs: never sent to OSV, never reported vulnerable
ignore_advisories = [
  "GHSA-xxxx-xxxx-xxxx",                          # OSV / GHSA / CVE id (aliases match too)
  { id = "CVE-2024-1234", until = "2026-12-31", reason = "not reachable" },   # reported again after `until`
]
"""
import datetime
import fnmatch
import re
from pathlib import Path

PUBLIC_NPM = ("https://registry.npmjs.org", "https://registry.yarnpkg.com", "https://registry.npmmirror.com")
KEYS = ("private_packages", "ignore_advisories")


def parse(data, warn) -> dict:
    """Validate the raw [deps] table. Bad entries print a warning and are dropped."""
    out: dict = {}
    if not isinstance(data, dict):
        warn("[deps] must be a table; ignored")
        return out
    for key in data:
        if key not in KEYS:
            warn(f"unknown key '{key}' in [deps]; ignored")
    pp = data.get("private_packages", [])
    if isinstance(pp, str):
        pp = [pp]
    if not isinstance(pp, list) or not all(isinstance(x, str) and x.strip() for x in pp):
        warn("[deps] private_packages must be a list of glob strings; ignored")
        pp = []
    if pp:
        out["private_packages"] = [x.strip() for x in pp]
    ignores = []
    raw = data.get("ignore_advisories", [])
    if not isinstance(raw, list):
        warn("[deps] ignore_advisories must be a list; ignored")
        raw = []
    for item in raw:
        entry = {"id": item} if isinstance(item, str) else item
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or not entry["id"].strip():
            warn(f"[deps] ignore_advisories entry {item!r} needs an id; ignored")
            continue
        until = entry.get("until")
        if until is not None:
            if isinstance(until, datetime.date):
                until = until.isoformat()[:10]
            try:
                datetime.date.fromisoformat(str(until))
            except ValueError:
                warn(f"[deps] ignore_advisories '{entry['id']}': until must be YYYY-MM-DD; entry ignored")
                continue
        ignores.append({"id": entry["id"].strip().upper(), "until": str(until) if until else None,
                        "reason": str(entry.get("reason") or "")})
    if ignores:
        out["ignore_advisories"] = ignores
    return out


def is_private(name: str, patterns: list[str]) -> bool:
    n = name.lower()
    return any(fnmatch.fnmatchcase(n, p.lower()) for p in patterns)


def active_ignores(cfg: dict, today: datetime.date | None = None) -> tuple[set[str], list[str]]:
    """(ids ignored today, notes for expired entries)."""
    today = today or datetime.date.today()
    ids, notes = set(), []
    for e in (cfg.get("deps") or {}).get("ignore_advisories", []):
        if e["until"] and datetime.date.fromisoformat(e["until"]) < today:
            notes.append(f"deps: ignore for {e['id']} expired on {e['until']}; reported again")
        else:
            ids.add(e["id"])
    return ids, notes


def _public(url: str) -> bool:
    return url.strip().strip("'\"").rstrip("/").startswith(PUBLIC_NPM)


def registry_rules(directory: Path, stop: Path | None, levels: int = 6) -> tuple[set[str], bool]:
    """(private npm scopes, default registry is private) from .npmrc / .yarnrc.yml in `directory` and parents."""
    scopes: set[str] = set()
    all_private = False
    d = directory.resolve()
    stop = stop.resolve() if stop is not None else None
    for _ in range(levels):
        npmrc, yarnrc = d / ".npmrc", d / ".yarnrc.yml"
        try:
            if npmrc.is_file():
                for line in npmrc.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = re.match(r"^\s*(@[\w.-]+):registry\s*=\s*(\S+)", line)
                    if m and not _public(m.group(2)):
                        scopes.add(m.group(1).lower())
                    m = re.match(r"^\s*registry\s*=\s*(\S+)", line)
                    if m and not _public(m.group(1)):
                        all_private = True
            if yarnrc.is_file():
                scope = None
                for line in yarnrc.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = re.match(r"^npmRegistryServer:\s*(\S+)", line)
                    if m and not _public(m.group(1)):
                        all_private = True
                    m = re.match(r"^\s{2}['\"]?@?([\w.-]+)['\"]?:\s*$", line)
                    if m:
                        scope = "@" + m.group(1).lower()
                    m = re.match(r"^\s{4,}npmRegistryServer:\s*(\S+)", line)
                    if m and scope and not _public(m.group(1)):
                        scopes.add(scope)
        except OSError:
            pass
        if d.parent == d or (stop is not None and d == stop):
            break
        d = d.parent
    return scopes, all_private


# ------------------------------------------------------------------ NuGet feeds (nuget.config)

PUBLIC_NUGET_HOSTS = {"api.nuget.org", "www.nuget.org", "nuget.org"}
# Prefixes never derived from project or feed names: hiding them would drop most public packages.
GENERIC_PREFIXES = {"microsoft", "system", "azure", "nuget", "dotnet", "net", "app", "api", "web", "src", "test",
                    "tests", "core", "common", "shared", "pkgs", "feed", "feeds", "packages", "private", "internal",
                    "nightly", "local"}


class NugetRules:
    """Private NuGet sources visible from one manifest folder (nuget.config from there up to the git root)."""

    def __init__(self, patterns: list[str], tokens: set[str], has_private: bool):
        self.patterns, self.tokens, self.has_private = patterns, tokens, has_private

    def is_private(self, package_id: str, project_tokens: set[str]) -> bool:
        if not self.has_private:
            return False
        low = package_id.lower()
        for p in self.patterns:
            if p == "*" or (p.endswith("*") and low.startswith(p[:-1])) or low == p:
                return True
        if self.patterns:
            return False  # packageSourceMapping is authoritative for the private sources it lists
        first = low.split(".", 1)[0]
        return first in self.tokens or first in project_tokens


def _token(text: str) -> str | None:
    t = (re.split(r"[^A-Za-z0-9]+", text.strip()) or [""])[0].lower()
    return t if len(t) >= 3 and t not in GENERIC_PREFIXES else None


def project_tokens(paths) -> set[str]:
    """First dotted segment of the scanned project names (Contoso.App.csproj -> contoso)."""
    out = set()
    for p in paths:
        if Path(p).suffix.lower() in {".csproj", ".fsproj", ".vbproj"}:
            t = _token(Path(p).stem.split(".", 1)[0])
            if t:
                out.add(t)
    return out


def _nuget_configs(d: Path) -> list[Path]:
    try:
        return sorted(c for c in d.iterdir() if c.name.lower() == "nuget.config" and c.is_file())
    except OSError:
        return []


def _public_nuget(url: str) -> bool:
    from .manifests import _host
    return _host(url) in PUBLIC_NUGET_HOSTS


def _parse_nuget_config(path: Path):
    """(sources {key: url}, cleared, mapping {key: [patterns]}) or None when unreadable."""
    import xml.etree.ElementTree as ET
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        root = ET.fromstring(re.sub(r'\sxmlns="[^"]+"', "", text, count=1))
    except ET.ParseError:
        return None
    sources, cleared, mapping = {}, False, {}
    for sec in root.iter():
        tag = sec.tag.lower() if isinstance(sec.tag, str) else ""
        if tag == "packagesources":
            for el in sec:
                t = el.tag.lower() if isinstance(el.tag, str) else ""
                if t == "clear":
                    cleared = True
                elif t == "add":
                    a = {k.lower(): v for k, v in el.attrib.items()}
                    if a.get("key"):
                        sources[a["key"].strip().lower()] = a.get("value", "")
        elif tag == "packagesourcemapping":
            for src in sec:
                if not isinstance(src.tag, str) or src.tag.lower() != "packagesource":
                    continue
                key = {k.lower(): v for k, v in src.attrib.items()}.get("key", "")
                for pk in src:
                    pat = {k.lower(): v for k, v in pk.attrib.items()}.get("pattern")
                    if pat:
                        mapping.setdefault(key.strip().lower(), []).append(pat.strip().lower())
    return sources, cleared, mapping


def nuget_rules(directory: Path, stop: Path | None, levels: int = 8) -> NugetRules:
    """Merge nuget.config files from `directory` up to `stop` (closest first; `<clear/>` hides farther sources).
    Private source = any source not on api.nuget.org (other hosts, local folders, UNC shares).
    With `<packageSourceMapping>`, packages matching a private source's patterns are private. Without a mapping
    nothing tells which package comes from which feed, so a package is private when its first dotted segment matches
    a private feed name, the feed URL's organization, or one of the scanned project names. Limitation: other private
    ids are still sent (they get no match); list them in [deps] private_packages."""
    d = directory.resolve()
    stop = stop.resolve() if stop is not None else None
    sources: dict[str, str] = {}
    mapping: dict[str, list[str]] = {}
    for _ in range(levels):
        done = False
        for cfg in _nuget_configs(d):
            parsed = _parse_nuget_config(cfg)
            if parsed is None:
                continue
            src, cleared, mp = parsed
            for k, v in src.items():
                sources.setdefault(k, v)
            for k, v in mp.items():
                mapping.setdefault(k, []).extend(v)
            done = done or cleared
        if done or d.parent == d or (stop is not None and d == stop):
            break
        d = d.parent
    private = {k: v for k, v in sources.items() if not _public_nuget(v)}
    if not private:
        return NugetRules([], set(), False)
    patterns = [p for k in private for p in mapping.get(k, [])] if mapping else []
    tokens = set()
    for k, url in private.items():
        for cand in (k, *_url_orgs(url)):
            t = _token(cand)
            if t:
                tokens.add(t)
    if mapping and not patterns:
        return NugetRules([], set(), False)  # mapping exists and sends nothing to the private feeds
    return NugetRules(patterns, tokens, True)


def _url_orgs(url: str) -> list[str]:
    """Organization-like parts of a feed URL: the first path segment and the first host label."""
    from urllib.parse import urlsplit
    try:
        u = urlsplit(url.strip())
    except ValueError:
        return []
    out = []
    segs = [s for s in u.path.split("/") if s]
    if segs:
        out.append(segs[0])
    if u.hostname:
        out.append(u.hostname.split(".", 1)[0])
    return out
