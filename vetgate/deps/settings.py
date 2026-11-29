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
