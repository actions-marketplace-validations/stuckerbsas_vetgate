"""IMPORT_NOT_DECLARED (low, practices; escalated by the hook when just added): a bare package import / require that no
package.json between the file and the repository root declares (dependencies, devDependencies, peerDependencies,
optionalDependencies) and no workspace package of those roots declares or is named, that is not a Node built-in, a
tsconfig / jsconfig `paths` alias or a package.json `imports` (#) entry. Typical of a hallucinated or forgotten package: the build breaks, or worse, someone
registers the name later (slopsquatting). Skipped when no package.json is found.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ...core import make_finding

BUILTINS = set("""
assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events
fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream
string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib test sqlite sea
""".split())
VIRTUAL_PREFIXES = ("virtual:", "astro:", "$app/", "$env/", "$lib", "bun:", "cloudflare:", "~", "#", "@/", "~~/",
                    "data:", "http:", "https:", "npm:", "jsr:", "node:")
MAX_UP = 12
_cache: dict[str, tuple[set[str], list[str]] | None] = {}


def _read_json(p: Path) -> dict:
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _strip_jsonc(text: str) -> str:
    """tsconfig is JSON with comments and trailing commas; strings (which may hold `//` or `/*`) are kept."""
    text = re.sub(r'("(?:\\.|[^"\\])*")|/\*.*?\*/|//[^\n]*', lambda m: m.group(1) or "", text, flags=re.S)
    return re.sub(r",(\s*[}\]])", r"\1", text)


def _aliases(d: Path) -> list[str]:
    out = []
    for p in sorted(d.glob("tsconfig*.json")) + [d / "jsconfig.json"]:  # Vite: tsconfig.app.json
        if not p.is_file():
            continue
        try:
            data = json.loads(_strip_jsonc(p.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError):
            continue
        opts = (data or {}).get("compilerOptions") or {}
        paths = opts.get("paths") or {}
        out += [k.split("*")[0] for k in paths if isinstance(k, str)]
        base = opts.get("baseUrl")
        if isinstance(base, str):  # `import x from "server/router"` resolves under baseUrl
            try:
                out += [f"{c.name}/" for c in (d / base).iterdir() if c.is_dir()]
            except OSError:
                pass
    return out


DEP_SECTIONS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")


def _deps(pkg: dict) -> set[str]:
    out: set[str] = set()
    for sec in DEP_SECTIONS:
        deps = pkg.get(sec)
        if isinstance(deps, dict):
            out |= set(deps)
    return out


_ws_cache: dict[str, set[str]] = {}


def _workspace_names(root: Path, pkg: dict) -> set[str]:
    """Names and dependencies of every workspace package: a dependency hoisted from a sibling workspace resolves, and
    the rule is after packages declared nowhere (hallucinated), not phantom dependencies. Cached per root."""
    key = str(root)
    if key not in _ws_cache:
        if len(_ws_cache) > 64:
            _ws_cache.clear()
        _ws_cache[key] = _workspace_scan(root, pkg)
    return _ws_cache[key]


def _workspace_scan(root: Path, pkg: dict) -> set[str]:
    pats = pkg.get("workspaces")
    if isinstance(pats, dict):
        pats = pats.get("packages")
    pats = list(pats) if isinstance(pats, list) else []
    pnpm = root / "pnpm-workspace.yaml"
    if pnpm.is_file():
        try:
            pats += re.findall(r"^\s*-\s*['\"]?([^'\"#\n]+?)['\"]?\s*$", pnpm.read_text(encoding="utf-8"), re.M)
        except OSError:
            pass
    names = set()
    for pat in pats:
        if not isinstance(pat, str) or pat.startswith("!"):
            continue
        base = pat.rstrip("/").replace("/**", "/*")
        dirs = root.glob(base) if "*" in base else [root / base]
        for d in dirs:
            wp = _read_json(d / "package.json") if d.is_dir() else {}
            if isinstance(wp.get("name"), str):
                names.add(wp["name"])
            names |= _deps(wp)
    return names


def declared(start: Path) -> tuple[set[str], list[str]] | None:
    """(declared package names, alias prefixes) for a file's directory, or None when no package.json is found."""
    key = str(start)
    if key in _cache:
        return _cache[key]
    names: set[str] = set()
    aliases: list[str] = []
    found = False
    d = start
    for _ in range(MAX_UP):
        pj = d / "package.json"
        if pj.is_file():
            found = True
            pkg = _read_json(pj)
            names |= _deps(pkg)
            if isinstance(pkg.get("name"), str):
                names.add(pkg["name"])
            names |= _workspace_names(d, pkg)
        aliases += _aliases(d)
        if (d / ".git").exists() or d.parent == d:
            break
        d = d.parent
    result = (names, aliases) if found else None
    if len(_cache) > 512:
        _cache.clear()
    _cache[key] = result
    return result


def package_of(spec: str) -> str | None:
    if not spec or spec.startswith((".", "/")) or spec.startswith(VIRTUAL_PREFIXES) or re.match(r"^[A-Za-z]:[\\/]", spec):
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
    if not re.match(r"^(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*$", name):
        return None  # template / alias syntax, not an npm name
    return name


def analyze(root, src: bytes, path: Path) -> list[dict]:
    from .common import iter_nodes, node_text
    specs = []
    for n in iter_nodes(root):
        if n.type in {"import_statement", "export_statement"}:
            s = n.child_by_field_name("source")
            if s is not None:
                specs.append((n, node_text(s, src).strip("'\"`")))
        elif n.type == "call_expression":
            fn = n.child_by_field_name("function")
            args = n.child_by_field_name("arguments")
            if fn is None or args is None or node_text(fn, src) not in {"require", "import", "require.resolve"}:
                continue
            first = next((a for a in args.children if a.is_named), None)
            if first is not None and first.type == "string":
                specs.append((n, node_text(first, src).strip("'\"")))
    if not specs:
        return []
    decl = declared(path.resolve().parent)
    if decl is None:
        return []
    names, aliases = decl
    out = []
    for node, spec in specs:
        pkg = package_of(spec)
        if pkg is None or pkg in names or pkg.split("/")[0] in BUILTINS or f"@types/{pkg}" in names:
            continue
        if any(a and spec.startswith(a) for a in aliases):
            continue
        f = make_finding(
            "IMPORT_NOT_DECLARED", node.start_point[0] + 1, severity="low", source=f"import '{spec}'",
            guard=f"'{pkg}' is not declared in any package.json up to the repository root",
            sink="module resolution / install",
            reason="Check the package really exists and is the one you mean (npm view NAME), then add it to "
                   "package.json; otherwise remove the import.")
        f["module"] = "nodejs-practices"
        f["escalate"] = True
        out.append(f)
    return out
