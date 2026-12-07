"""PHP cross-file taint (vetgate/crossfile.py contract, PHP pack).

The PHP engine (`taint.py`) already follows calls, constructor state, parent classes, traits and typed properties
inside ONE source. Instead of teaching it to read summaries of other files, this pack gives it the other files: the
project files a scanned file depends on (includes, classes by namespace / PSR-4, functions defined elsewhere, an interface's
single implementation) are put in front of it in one merged source, the unchanged per-file analysis runs over the merge, and
every finding is mapped back to the file and line it belongs to. A sink inside a dependency is reported only when the
engine saw request data reach it from the scanned file (the engine seeds callee parameters from call sites); sanitizers,
validators, casts, allow-lists and throwing guards in other files apply exactly as they do in the same file because the
engine reads their bodies. No second taint engine and no name heuristics: files are chosen by resolving names (use,
namespace, composer PSR-4, include paths), never by what they are called.

Provider contract (crossfile.py): `resolve` = include / class / function name -> project file; `summarize` = the cheap
per-file unit (declarations, references, called names); `compute_sinks` has nothing to do here (the merged run is the
expensive stage and happens per scanned file, bounded by the caps below).
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

from ... import crossfile as cf
from ...crossfile import Export, FileSummary
from .common import iter_nodes

SMALL_DEP = 6_000          # small files (validators, interfaces, DTOs) are always kept: a control may live there
MAX_DEPS = 8              # dependency files merged into one run
MAX_MERGED_BYTES = 360_000
MAX_DEP_BYTES = 200_000
MAX_LIVE_BYTES = 60_000   # code left after pruning that one merged run may hold
MAX_REACH_HOPS = 2        # name-level closure of 'calls a member that holds a sink' (more hops make every common name reach)
MAX_REF_DEPTH = 3         # a -> b -> c -> d
MAX_INDEX_FILES = 25_000
MAX_INDEX_BYTES = 400_000
INDEX_SKIP_DIRS = {"vendor", "node_modules", ".git", "storage", "cache", "bootstrap", "tests", "test", "spec", "docs",
                   "dist", "build", "public_html_cache", "wp-includes", "wp-admin", ".idea", ".vscode", "bower_components"}

# rules whose finding depends on request data reaching a sink (the only ones a merged run may add)
FLOW_RULES = {"SQL_INJ", "CMD_INJ", "PATH_TRAVERSAL", "SSRF", "OPEN_REDIRECT", "XSS_RAW_HTML", "CODE_INJECTION",
              "LDAP_INJ", "INSECURE_DESERIALIZATION", "NOSQL_INJ", "REGEX_INJECTION", "XXE", "MASS_ASSIGNMENT_ROLE"}

BUILTIN_TYPES = {"self", "static", "parent", "array", "string", "int", "float", "bool", "mixed", "void", "null", "callable",
                 "iterable", "object", "never", "false", "true", "closure", "stdclass", "exception", "throwable",
                 "arrayaccess", "countable", "iterator", "iteratoraggregate", "jsonserializable", "stringable",
                 "traversable", "generator", "datetime", "datetimeinterface", "datetimeimmutable", "pdo", "pdostatement"}

# gate only: a file that can hold or receive request data (the merged run is skipped for files where nothing could flow)
SRC_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|Request\b|\brequest\s*\(|filter_input|php://input|"
                    r"get_query_var|getallheaders|\$args\b|->(?:input|query|post|cookies|attributes|get_param|"
                    r"get_params|get_json_params|get_body_params|get_query_params|getQueryParams|getParsedBody)\b|"
                    r"Controller\b|Route::|add_shortcode|add_action|add_filter|\$this->input\b|\$_ENV")

# gate only: a file with none of these can neither start nor end a flow, so it is merged only as a link between files that do
SINK_RE = re.compile(r"(?i)\b(?:echo|print|include|include_once|require|require_once)\b[^;]*\$|"
                     r"\b(?:\w*query\w*|exec|\w*execute\w*|select|raw|system|passthru|popen|proc_open|shell_exec|eval|"
                     r"file_get_contents|fopen|readfile|file_put_contents|unlink|curl_\w+|header|withheader|setheader|location|redirect|"
                     r"unserialize|simplexml_\w+|loadxml|ldap_\w+|preg_replace|get_results|get_row|get_var|prepare|"
                     r"move_uploaded_file|call_user_func\w*|assert|create_function|mysqli?_\w+|pg_\w+)\s*\((?:[^();$]|\([^();$]*\))*\$|"
                     # query builders: the sql text is the first argument, later arguments are bindings (safe)
                     r"(?:->|::)(?:select|selectraw|where|orwhere|orderby|orderbydesc|groupby|having|orhaving|\w*raw)\(\s*(?!(?:static\s+)?(?:function|fn)\b)[^,;)]*\$")
RETURN_VAR_RE = re.compile(r"\breturn\b[^;]*\$")
STR_NAME_RE = re.compile(r"""['"]([A-Za-z_]\w*)['"]""")  # callbacks are often named by string (add_action, [$this, 'name'])
ARG_CALL_RE = re.compile(r"(?<![>:\w$])([A-Za-z_]\w*)\s*\((?:[^();$]|\([^();$]*\))*\$")  # function called with a variable argument (also inside a nested call)
STRONG_SRC_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\b|filter_input|php://input|getallheaders|get_query_var")  # a dependency that reads the request itself
# a dependency member that reads request data itself (a type hint or a class name is not a read)
HOT_SRC_RE = re.compile(STRONG_SRC_RE.pattern + r"|\$_(?:FILES|SERVER)\b|\brequest\s*\(|->(?:input|query|post|cookies|get_param|get_params|get_json_params|get_body_params|get_query_params|getQueryParams|getParsedBody|all|only)\(")
MEMBER_SRC_RE = re.compile(STRONG_SRC_RE.pattern + r"|\$_(?:FILES|SERVER)\b|(?:\$request|\$this->request|\brequest\s*\(\s*\)|\$req)\s*(?:->\s*\w+\s*)?->\s*(?:input|query|post|cookies|get\w*|all|only|header\w*|file\w*|param\w*|json)\(|->(?:get_param|get_params|get_json_params|get_body_params|get_query_params|getQueryParams|getParsedBody)\(")  # request reads (not Collection / Builder methods of the same name)
USE_RE = re.compile(r"(?m)^(\s*)use\s+(?!function\b|const\b)([^;{(]+?)\s*;")
USE_GROUP_RE = re.compile(r"(?m)^(\s*)use\s+(?!function\b|const\b)([\w\\]+)\\\{([^}]*)\}\s*;")
NS_RE = re.compile(r"(?m)^\s*namespace\s+([\w\\]+)\s*[;{]")
DECL_RE = re.compile(r"(?m)^\s*(?:(?:abstract|final|readonly)\s+)*(class|interface|trait|enum)\s+(\w+)([^{;]*)\{")
EXTENDS_RE = re.compile(r"\bextends\s+([\w\\]+(?:\s*,\s*[\w\\]+)*)")
IMPLEMENTS_RE = re.compile(r"\bimplements\s+([\w\\]+(?:\s*,\s*[\w\\]+)*)")
FUNC_DEF_RE = re.compile(r"(?m)^([ \t]*)function\s+&?(\w+)\s*\(")
METHOD_DEF_RE = re.compile(r"\bfunction\s+&?(\w+)\s*\(")
INCLUDE_RE = re.compile(r"\b(?:include|require)(?:_once)?\b\s*\(?\s*([^;]*?)\s*\)?\s*;")
THIS_CALLED_RE = re.compile(r"(?:\$this->|self::|static::|parent::)\s*(\w+)\s*\(")
RET_CALLS_RE = re.compile(r"\breturn\b([^;]*)")
ASSIGN_CALL_RE = re.compile(r"\$(\w+)\s*=\s*(?:\$?\\?[\w\\]+(?:(?:::|->)\w+)*(?:::|->))?(\w+)\s*\(")
STATIC_CALLED_RE = re.compile(r"::\s*(\w+)\s*\(")
CALLED_RE = re.compile(r"(?:->|::)\s*(\w+)\s*\(")
FN_CALL_RE = re.compile(r"(?<![\w$>\\:])([A-Za-z_]\w*)\s*\(")
NEW_ARGS_RE = re.compile(r"\bnew\s+\\?([\w\\]+)\s*\(\s*[^)\s]")
NAME = r"\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*"
TYPE_RES = [
    re.compile(r"(?<![\w$>\\])(" + NAME + r")\s*::"),
    re.compile(r"\bnew\s+(" + NAME + r")"),
    re.compile(r"\binstanceof\s+(" + NAME + r")"),
    re.compile(r"[(,|?&]\s*\??(" + NAME + r")\s+&?(?:\.\.\.)?\$\w+"),
    re.compile(r"\b(?:public|protected|private|var|static|readonly)\s+(?:static\s+|readonly\s+)*\??(" + NAME + r")\s+\$\w+"),
    re.compile(r"\)\s*:\s*\??(" + NAME + r")\s*[{;]"),
    re.compile(r"\bcatch\s*\(\s*(" + NAME + r")"),
    re.compile(r"@(?:var|param|return)\s+\\?(" + NAME + r")"),
]


class Unit:
    """Cheap, regex-level facts about one PHP file (the `FileSummary.unit` of this pack)."""
    __slots__ = ("path", "data", "text", "ns", "uses", "decls", "funcs", "methods", "parents", "types", "includes",
                 "calls", "called", "new_args", "has_src", "lines", "bad", "allm", "keys", "sinky", "strong_src", "argcalls", "members", "names", "sinkinfo")


def _decode(source: bytes) -> str:
    return source.decode("utf-8", errors="ignore")


def _indent(g: str) -> int:
    return len(g.rsplit("\n", 1)[-1].expandtabs(4))


def _split_as(part: str) -> tuple[str, str]:
    bits = re.split(r"\s+as\s+", part.strip(), maxsplit=1, flags=re.I)
    return bits[0].strip().lstrip("\\"), (bits[1].strip() if len(bits) > 1 else "")


def _uses_of(text: str) -> dict[str, str]:
    """Top-level `use` imports: lower-case alias -> fully qualified name."""
    out: dict[str, str] = {}
    for m in USE_GROUP_RE.finditer(text):
        if _indent(m.group(1)):
            continue
        base = m.group(2)
        for part in m.group(3).split(","):
            if not part.strip() or part.strip().lower().startswith(("function ", "const ")):
                continue
            nm, alias = _split_as(part)
            out[(alias or nm.rsplit("\\", 1)[-1]).lower()] = (base + "\\" + nm).lstrip("\\")
    for m in USE_RE.finditer(text):
        if _indent(m.group(1)):
            continue
        for part in m.group(2).split(","):
            nm, alias = _split_as(part)
            if re.fullmatch(r"[\w\\]+", nm):
                out.setdefault((alias or nm.rsplit("\\", 1)[-1]).lower(), nm)
    return out


def _names(chunk: str) -> list[str]:
    return [x.strip() for x in chunk.split(",") if x.strip()]


def build_unit(path: Path, data: bytes) -> Unit:
    u = Unit()
    u.path, u.data = path, data
    u.allm = None
    u.keys = None
    u.text = text = _decode(data)
    u.lines = data.count(b"\n") + 1
    u.bad = max((len(x) for x in data[:200_000].split(b"\n")), default=0) > 3000
    m = NS_RE.search(text)
    u.ns = m.group(1) if m else ""
    u.uses = _uses_of(text)
    u.decls = []
    u.parents = []
    for d in DECL_RE.finditer(text):
        kind, nm, rest = d.group(1), d.group(2), d.group(3)
        fq = (u.ns + "\\" + nm) if u.ns else nm
        ext = [x for g in EXTENDS_RE.findall(rest) for x in _names(g)]
        imp = [x for g in IMPLEMENTS_RE.findall(rest) for x in _names(g)]
        u.decls.append((kind, fq, ext, imp))
        u.parents += ext + imp
    for m in USE_RE.finditer(text):  # trait use inside a class body is indented; top-level imports are not
        if m.group(1) and "\n" not in m.group(1) and len(m.group(1).expandtabs(4)) >= 4:
            for part in m.group(2).split(","):
                nm = re.split(r"\s+as\s+", part.strip(), flags=re.I)[0].strip()
                if re.fullmatch(NAME, nm):
                    u.parents.append(nm)
    has_class = bool(u.decls)
    u.funcs = {n.lower() for ind, n in FUNC_DEF_RE.findall(text) if not has_class or not ind}
    u.methods = {n.lower() for n in METHOD_DEF_RE.findall(text)}
    types: list[str] = []
    for rx in TYPE_RES:
        types += rx.findall(text)
    u.types = [t for t in dict.fromkeys(types) if t.lower().lstrip("\\") not in BUILTIN_TYPES]
    u.includes = [m.group(1) for m in INCLUDE_RE.finditer(text) if len(m.group(1)) < 300]
    u.called = {x.lower() for x in CALLED_RE.findall(text)}
    u.calls = {x.lower() for x in FN_CALL_RE.findall(text)} - u.funcs
    u.new_args = {x.lower().lstrip("\\") for x in NEW_ARGS_RE.findall(text)}
    u.has_src = bool(SRC_RE.search(text))
    u.members = None
    u.sinkinfo = {}
    u.names = {x.lower() for x in STR_NAME_RE.findall(text)} | u.called | u.calls
    u.argcalls = {x.lower() for x in ARG_CALL_RE.findall(text)}
    u.strong_src = bool(STRONG_SRC_RE.search(text))
    u.sinky = u.has_src or bool(SINK_RE.search(text))
    return u


# ------------------------------------------------------------------ project index
class Index:
    def __init__(self, root: Path):
        self.root = root
        self.psr4: list[tuple[str, Path]] = []
        self.files: list[Path] = []                 # composer "autoload.files": always loaded
        self.classes: dict[str, Path] = {}          # lower-case FQN -> file
        self.kinds: dict[str, str] = {}             # lower-case FQN -> class / interface / trait / enum
        self.functions: dict[str, list[Path]] = {}  # lower-case name -> files defining it at top level
        self.implementers: dict[str, list[str]] = {}  # lower-case FQN of an interface / base class -> FQNs
        self.walked = False
        self.methods: set[str] = set()                # lower-case names of every function / method the walk saw
        self.src_names: set[str] = set()              # members that hand request data back to their caller
        self.src_free: set[str] = set()               # ...of those, plain functions and static methods (resolvable by name)
        self.short: set[str] = set()                  # lower-case short class names
        self.sinky: set[str] = set()                  # names of members whose text holds a sink fed by a variable
        self.calls_of: dict[str, set[str]] = {}       # member name -> names it calls
        self.sinky_classes: set[str] = set()          # short names of classes with such a member
        self.ret_calls: dict[str, set[str]] = {}      # member name -> names called in its return statements
        self.free_names: set[str] = set()             # names defined as plain functions / static methods
        self.cm_sinky: set[tuple[str, str]] = set()   # (class, member) whose text holds a sink fed by a variable
        self.cm_src: set[tuple[str, str]] = set()     # (class, member) that hands request data back
        self.cm_calls: dict[tuple[str, str], set[str]] = {}  # (class, member) -> names it calls
        self.cm_all: set[tuple[str, str]] = set()     # (class, member) defined in the project
        self._reach: set[str] | None = None
        self._src: tuple[set[str], set[str]] | None = None

    def sources(self) -> tuple[set[str], set[str]]:
        """(members that hand request data back, of those the ones resolvable by name alone), closed over `return other()`."""
        if self._src is None:
            allr, free = set(self.src_names), set(self.src_free)
            for _ in range(5):
                more = {n for n, cs in self.ret_calls.items() if n not in allr and cs & allr}
                if not more:
                    break
                allr |= more
                free |= {n for n in more if cs_free(self, n)}
            self._src = (allr, free)
        return self._src

    def reach(self) -> set[str]:
        """Names of members that hold a sink, or call one that does (by name: an over-approximation)."""
        if self._reach is None:
            r = set(self.sinky)
            for _ in range(MAX_REACH_HOPS):
                more = {n for n, cs in self.calls_of.items() if n not in r and cs & r}
                if not more:
                    break
                r |= more
            self._reach = r
        return self._reach

    def class_path(self, fqn: str) -> Path | None:
        fqn = fqn.lstrip("\\")
        hit = self.classes.get(fqn.lower())
        if hit is not None:
            return hit
        for prefix, d in self.psr4:
            if fqn.lower().startswith(prefix.lower()):
                rel = fqn[len(prefix):].replace("\\", "/")
                for cand in (d / (rel + ".php"),):
                    if _isfile(cand):
                        return cand
        return None


def _isfile(p: Path) -> bool:
    memo = getattr(cf._state, "php_isfile", None)
    if memo is None:
        memo = cf._state.php_isfile = {}
    r = memo.get(p)
    if r is None:
        try:
            r = p.is_file()
        except OSError:
            r = False
        memo[p] = r
    return r


def _read_composer(idx: Index) -> None:
    cj = idx.root / "composer.json"
    try:
        data = json.loads(cj.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError):
        return
    auto = data.get("autoload") if isinstance(data, dict) else None
    if not isinstance(auto, dict):
        return
    for key in ("psr-4", "psr-0"):
        for prefix, dirs in (auto.get(key) or {}).items():
            for d in ([dirs] if isinstance(dirs, str) else dirs if isinstance(dirs, list) else []):
                if isinstance(d, str):
                    idx.psr4.append((prefix if prefix.endswith("\\") or not prefix else prefix + "\\", (idx.root / d).resolve()))
    for f in auto.get("files") or []:
        if isinstance(f, str):
            idx.files.append((idx.root / f).resolve())
    idx.psr4.sort(key=lambda x: -len(x[0]))


def _walk_index(idx: Index) -> None:
    n = 0
    stack = [idx.root]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name not in INDEX_SKIP_DIRS and not e.name.startswith("."):
                            stack.append(Path(e.path))
                        continue
                    if not e.name.endswith(".php") or e.name.endswith(".blade.php"):
                        continue
                    n += 1
                    if n > MAX_INDEX_FILES:
                        return
                    if e.stat(follow_symlinks=False).st_size > MAX_INDEX_BYTES:
                        continue
                    text = Path(e.path).read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                _index_text(idx, Path(e.path).resolve(), text)


def name_defined(idx: Index, cls: str) -> bool:
    return cls in idx.short


def cs_free(idx, name: str) -> bool:
    return name in idx.free_names


def _is_free(text: str, pos: int, has_class: bool) -> bool:
    """A plain function, or a static method: resolvable by its name (and class) alone, without knowing a receiver's type."""
    line = text[max(0, text.rfind(chr(10), 0, pos) + 1):pos]
    return not has_class or "static" in line


def _index_text(idx: Index, path: Path, text: str) -> None:
    low = text
    if "class " not in low and "interface " not in low and "trait " not in low and "enum " not in low and "function " not in low:
        return
    m = NS_RE.search(text)
    ns = m.group(1) if m else ""
    uses = None
    has_class = False
    for d in DECL_RE.finditer(text):
        has_class = True
        kind, nm, rest = d.group(1), d.group(2), d.group(3)
        fq = (ns + "\\" + nm) if ns else nm
        key = fq.lower()
        idx.classes.setdefault(key, path)
        idx.kinds.setdefault(key, kind)
        parents = [x for g in EXTENDS_RE.findall(rest) for x in _names(g)] + \
                  [x for g in IMPLEMENTS_RE.findall(rest) for x in _names(g)]
        if parents:
            if uses is None:
                uses = _uses_of(text)
            for p in parents:
                pf = _qualify(p, ns, uses)
                idx.implementers.setdefault(pf.lower(), []).append(fq)
    for ind, name in FUNC_DEF_RE.findall(text):
        if not has_class or not ind:
            idx.functions.setdefault(name.lower(), []).append(path)
    hits = list(METHOD_DEF_RE.finditer(text))
    for h in hits:
        if _is_free(text, h.start(), has_class):
            idx.free_names.add(h.group(1).lower())
    names = {m.group(1).lower() for m in hits}
    idx.methods |= names
    any_sink = False
    decl_at = [(d.start(), d.group(2).lower()) for d in DECL_RE.finditer(text)]
    for i, m in enumerate(hits):  # a member's text runs to the next `function` keyword (rough, enough for a name-level gate)
        body = text[m.start():hits[i + 1].start() if i + 1 < len(hits) else len(text)]
        nm = m.group(1).lower()
        owner = ""
        for pos0, cname in decl_at:
            if pos0 < m.start():
                owner = cname
        if owner:
            idx.cm_all.add((owner, nm))
            idx.cm_calls.setdefault((owner, nm), set()).update({x.lower() for x in CALLED_RE.findall(body)} | {x.lower() for x in FN_CALL_RE.findall(body)})
        if MEMBER_SRC_RE.search(body) and RETURN_VAR_RE.search(body):
            idx.src_names.add(nm)
            if owner:
                idx.cm_src.add((owner, nm))  # hands request data back to its caller
            if _is_free(text, m.start(), has_class):
                idx.src_free.add(nm)
        for rt in RET_CALLS_RE.findall(body):  # `return other(...)`: hands back whatever `other` hands back
            idx.ret_calls.setdefault(nm, set()).update({x.lower() for x in FN_CALL_RE.findall(rt)} | {x.lower() for x in CALLED_RE.findall(rt)})
        if SINK_RE.search(body):
            idx.sinky.add(nm)
            any_sink = True
            if owner:
                idx.cm_sinky.add((owner, nm))
        idx.calls_of.setdefault(nm, set()).update({x.lower() for x in CALLED_RE.findall(body)} | {x.lower() for x in FN_CALL_RE.findall(body)})
    for d in DECL_RE.finditer(text):
        idx.short.add(d.group(2).lower())
        if any_sink:
            idx.sinky_classes.add(d.group(2).lower())


def _qualify(name: str, ns: str, uses: dict[str, str]) -> str:
    """Fully qualified class name (original case) for a name as written in a file of namespace `ns`."""
    if name.startswith("\\"):
        return name[1:]
    first, _, rest = name.partition("\\")
    hit = uses.get(first.lower())
    if hit:
        return hit + ("\\" + rest if rest else "")
    return (ns + "\\" + name) if ns else name


def index_for_has_psr4(root: Path) -> bool:
    """False when the project has no composer PSR-4 map: a single-file scan then still indexes the tree (bounded) because
    nothing else says where a class lives."""
    idx = index_for(root, False)
    return bool(idx.psr4)


def index_for(root: Path, walk: bool) -> Index:
    cache = getattr(cf._state, "php_indexes", None)
    if cache is None:
        cache = cf._state.php_indexes = {}
    key = (str(root), bool(walk))
    got = cache.get(key)
    if got is not None:
        return got
    idx = Index(root)
    try:
        _read_composer(idx)
        if walk:
            _walk_index(idx)
            idx.walked = True
        for f in idx.files:
            if _isfile(f):
                _index_text(idx, f, f.read_text(encoding="utf-8", errors="ignore"))
    except Exception:  # noqa: BLE001
        pass
    cache[key] = idx
    return idx


def _derive_psr4(idx: Index, u: Unit) -> None:
    """PSR-4 style mappings read off this file's own location (namespace App/Http in .../app/Http/: App -> .../app),
    for projects without a composer.json and scans that may not walk the tree."""
    if not u.ns or not u.decls:
        return
    ns = u.ns.split("\\")
    dirs = [x.lower() for x in u.path.parent.parts]
    j = 0
    while j < len(ns) and j < len(dirs) - 1 and dirs[-1 - j] == ns[-1 - j].lower():
        j += 1
    parents = list(u.path.parents)
    for k in range(1, j + 1):
        if k < len(parents):
            prefix = "\\".join(ns[:len(ns) - k])
            pair = ((prefix + "\\") if prefix else "", parents[k])
            if pair not in idx.psr4:
                idx.psr4.append(pair)
    idx.psr4.sort(key=lambda x: -len(x[0]))


# ------------------------------------------------------------------ include paths
def _split_concat(expr: str) -> list[str]:
    parts, depth, cur, q = [], 0, [], ""
    for ch in expr:
        if q:
            cur.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "'\"":
            q = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth -= 1
            cur.append(ch)
        elif ch == "." and depth == 0:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur).strip())
    return [p for p in parts if p]


def _eval_part(part: str, here: Path) -> str | None:
    """Value of one operand of an include expression, or None when it is not a compile-time path."""
    p = re.sub(r"\s+", "", part) if not part.strip().startswith(("'", '"')) else part.strip()
    m = re.fullmatch(r"""'([^']*)'|"([^"$\{]*)\"""", p)
    if m:
        return m.group(1) if m.group(1) is not None else m.group(2)
    if p == "__DIR__":
        return str(here.parent)
    if p == "__FILE__":
        return str(here)
    m = re.fullmatch(r"dirname\((.+?)(?:,(\d))?\)", p)
    if m:
        base = _eval_part(m.group(1), here)
        if base is None:
            return None
        q = Path(base)
        for _ in range(int(m.group(2) or 1)):
            q = q.parent
        return str(q)
    m = re.fullmatch(r"(plugin_dir_path|plugin_dir_url|realpath|untrailingslashit|trailingslashit)\((.+)\)", p)
    if m:
        base = _eval_part(m.group(2), here)
        if base is None:
            return None
        if m.group(1) == "plugin_dir_path":
            return str(Path(base).parent) + "/" if base == str(here) else base.rstrip("/\\") + "/"
        if m.group(1) == "trailingslashit":
            return base.rstrip("/\\") + "/"
        return base
    return None


def resolve_include(expr: str, here: Path, root: Path) -> Path | None:
    parts = _split_concat(expr)
    if not parts:
        return None
    vals = [_eval_part(x, here) for x in parts]
    if all(v is not None for v in vals):
        joined = "".join(vals)
        cands = [Path(joined)] if os.path.isabs(joined) or re.match(r"^[A-Za-z]:[\\/]", joined) else \
            [here.parent / joined, root / joined]
    else:
        tail = []
        for v in reversed(vals):
            if v is None:
                break
            tail.append(v)
        t = "".join(reversed(tail)).replace("\\", "/")
        if not t.strip("/"):
            return None
        cands = [here.parent / t.lstrip("/"), root / t.lstrip("/")]
    for c in cands:
        try:
            r = c.resolve()
            if r.is_file() and r.suffix.lower() in {".php", ".inc", ".phtml"}:
                return r
        except OSError:
            continue
    return None


# ------------------------------------------------------------------ provider (crossfile.py contract)
class Provider:
    language = "php"

    def resolve(self, importer: Path, spec: str) -> Path | None:
        """An include expression (`__DIR__ . '/x.php'`) -> the project file."""
        return resolve_include(spec, importer, _root_of(importer))

    def summarize(self, path: Path, source: bytes) -> FileSummary | None:
        u = build_unit(path, source)
        fs = FileSummary(path=str(path), module=Export(kind="module"))
        fs.unit = u  # type: ignore[attr-defined]
        return fs

    def compute_sinks(self, summary: FileSummary, path: Path, source: bytes) -> None:
        return None  # the merged run (analyze below) is the sink stage


PROVIDER = Provider()


VENDOR_AUTOLOAD_RE = re.compile(r"""require(?:_once)?\s*\(?\s*([^;]*?vendor/autoload\.php['"])""")


def _root_of(path: Path, options: dict | None = None) -> Path:
    """Project root: the nearest .git / composer.json / project marker; without one, the directory a Composer autoloader
    include points into (`__DIR__ . '/../vendor/autoload.php'`), the scan target that holds the file, or the directory
    above the top of the file's own namespace tree (namespace App/Http in .../app/Http/ gives the directory above app/)."""
    from ...globallimit import MARKERS, project_root
    path = path.resolve()
    memo = getattr(cf._state, "php_roots", None)
    if memo is None:
        memo = cf._state.php_roots = {}
    hit = memo.get(path.parent, False)
    if hit is False:
        root = project_root(path)
        hit = memo[path.parent] = root if ((root / ".git").exists() or any((root / m).exists() for m in MARKERS)) else None
    if hit is not None:
        return hit
    root = project_root(path)
    try:
        with open(path, "rb") as fh:
            head = fh.read(8000).decode("utf-8", errors="ignore")
    except OSError:
        return root
    m = VENDOR_AUTOLOAD_RE.search(head)
    if m:
        parts = _split_concat(m.group(1))
        vals = [_eval_part(x, path) for x in parts]
        if vals and all(v is not None for v in vals):
            joined = "".join(vals)
            if not os.path.isabs(joined):
                joined = str(path.parent / joined)
            return Path(os.path.normpath(joined)).parent.parent
    for r in (options or {}).get("scan_roots", ()):
        rp = Path(r)
        if rp == path.parent or rp in path.parents:
            return rp
    n = NS_RE.search(head)
    if n:
        ns = n.group(1).lower().split("\\")
        dirs = [x.lower() for x in path.parent.parts]
        k = 0
        while k < len(ns) and k < len(dirs) - 1 and dirs[-1 - k] == ns[-1 - k]:
            k += 1
        if k and k < len(path.parents):
            return path.parents[k]
    return root


def _unit(path: Path, root: str) -> Unit | None:
    fs = cf.summary_of(PROVIDER, path, root)
    return getattr(fs, "unit", None) if fs is not None else None


# ------------------------------------------------------------------ dependency selection
def _direct(u: Unit, idx: Index, root: Path, taken: set[str]) -> list[Path]:
    out: list[Path] = []

    def add(p):
        if p is not None and str(p) not in taken and p not in out:
            out.append(p)

    for expr in u.includes:
        ip = resolve_include(expr, u.path, root)
        iu = _unit(ip, str(root)) if ip is not None else None
        if iu is not None and iu.funcs and not iu.decls and not ((u.argcalls & iu.funcs) or (iu.strong_src and u.calls & iu.funcs)):
            continue  # a function library nothing is passed into: no flow can cross it
        add(ip)
    own = {d[1].lower() for d in u.decls}

    def klass(raw: str, always: bool):
        fq = _qualify(raw, u.ns, u.uses)
        if fq.lower() in own or fq.lower() in BUILTIN_TYPES:
            return
        p = idx.class_path(fq)
        if p is None:
            return
        du = _unit(p, str(root))
        if du is None:
            return
        impls: list[Path] = []
        kind = idx.kinds.get(fq.lower())
        if kind in {None, "interface", "class"}:  # an interface / base class: its single implementation completes it
            subs = idx.implementers.get(fq.lower(), [])
            if len(subs) == 1:
                sp = idx.class_path(subs[0])
                if sp is not None and (kind == "interface" or any(d[0] == "class" and "abstract" in _decl_head(du) for d in du.decls)):
                    impls.append(sp)
        relevant = always or bool((u.called & _all_methods(du, idx, root)) - {"__construct"}) or \
            fq.lower() in u.new_args or raw.lower().lstrip("\\") in u.new_args or \
            any(d[0] in {"interface", "trait"} for d in du.decls)
        if relevant:
            add(p)
            for sp in impls:
                add(sp)

    for raw in u.parents:
        klass(raw, True)
    for raw in u.types:
        klass(raw, False)
    if idx.functions:
        for name in sorted(u.calls):
            files = idx.functions.get(name)
            if files:
                chosen = [f for f in files if str(f) in taken]
                if chosen:
                    continue
                if len(files) == 1:
                    add(files[0])
    return out


def _all_methods(du: Unit, idx: Index, root: Path, depth: int = 0) -> set[str]:
    """Methods a class declares plus the ones it inherits from parents / traits / interfaces (bounded)."""
    got = du.allm
    if got is not None:
        return got
    out = set(du.methods)
    du.allm = out  # recursion guard
    if depth < 3:
        for raw in du.parents:
            p = idx.class_path(_qualify(raw, du.ns, du.uses))
            pu = _unit(p, str(root)) if p is not None else None
            if pu is not None:
                out |= _all_methods(pu, idx, root, depth + 1)
    return out


def _decl_head(du: Unit) -> str:
    m = re.search(r"(?m)^\s*(?:(?:abstract|final)\s+)+class\s+\w+", du.text)
    return m.group(0) if m else ""


def plan(main: Unit, idx: Index, root: Path) -> list[Unit]:
    """Dependency units of `main`, nearest first (at most MAX_DEPS files / MAX_MERGED_BYTES bytes)."""
    taken = {str(main.path)}
    order: list[Unit] = []
    frontier = [(main, 0)]
    kids: dict[str, list[Unit]] = {}
    total = len(main.data)
    # composer "autoload.files" define functions for the whole app
    while frontier:
        u, depth = frontier.pop(0)
        if depth >= MAX_REF_DEPTH:
            continue
        for p in _direct(u, idx, root, taken):
            du = _unit(p, str(root))
            if du is None or du.bad or str(p) in taken or len(du.data) > MAX_DEP_BYTES:
                continue
            if len(order) >= MAX_DEPS or total + len(du.data) > MAX_MERGED_BYTES:
                continue
            taken.add(str(p))
            kids.setdefault(str(u.path), []).append(du)
            order.append(du)
            total += len(du.data)
            frontier.append((du, depth + 1))
    # a dependency may redefine what the file (or another dependency) already declares: the engine resolves by short
    # name, so ambiguous classes / functions would be matched to the wrong body. Keep the first declaration only.
    seen_c = {d[1].rsplit("\\", 1)[-1].lower() for d in main.decls}
    seen_f = set(main.funcs)
    keep: list[Unit] = []
    for du in order:
        shorts = {d[1].rsplit("\\", 1)[-1].lower() for d in du.decls}
        if shorts & seen_c or du.funcs & seen_f:
            continue
        seen_c |= shorts
        seen_f |= du.funcs
        keep.append(du)
    # a dependency that cannot touch request data or a sink, and leads to none that can, adds cost and no finding
    def useful(du: Unit, seen=()) -> bool:
        return du.sinky or len(du.data) <= SMALL_DEP or any(useful(k) for k in kids.get(str(du.path), []) if k.path not in seen)
    return [du for du in keep if useful(du)]


# ------------------------------------------------------------------ cheap pre-check (no engine)
TAINT_SEED_RE = re.compile(STRONG_SRC_RE.pattern + r"|\$_(?:FILES|SERVER)\b|\brequest\s*\(|\$request\b|->request\b|\$args\b|"
                           r"->(?:input|query|post|cookies|get_param|get_params|get_json_params|get_body_params|get_query_params|"
                           r"getQueryParams|getParsedBody|all|only|header|headers|get)\b")
ASSIGN_RE = re.compile(r"\$(\w+)((?:\[[^\]]*\]|->\w+)*)\s*(?:\.|\+|\?\?)?=(?!=)([^;]*)")
VAR_RE = re.compile(r"\$(\w+)")
CALL_ARGS_RE = re.compile(r"(?:->|::|\bnew\s+\\?|(?<![\w$>:\\]))\s*([A-Za-z_]\w*)\s*\(")
REQUEST_PARAM_RE = re.compile(r"(?:Request|ServerRequestInterface|FormRequest)\s+\$(\w+)")


def _tainted_names(text: str) -> tuple[set[str], bool]:
    """Variables a request value can reach inside one file (syntactic, 3 rounds), and whether such a value is stored in a property."""
    tainted = set(REQUEST_PARAM_RE.findall(text))
    for pm in PARAM_LIST_RE.finditer(text):  # a callback / handler parameter may carry request data handed in by the framework
        tainted.update(v for v in VAR_RE.findall(pm.group(1)) if v != "this")
    assigns = [(m.group(1), m.group(2), m.group(3)) for m in ASSIGN_RE.finditer(text)]
    stored = False
    for _ in range(3):
        grew = False
        for var, tail, rhs in assigns:
            if not (TAINT_SEED_RE.search(rhs) or any(v in tainted for v in VAR_RE.findall(rhs))):
                continue
            if tail.startswith("->"):
                stored = True
            if var not in tainted:
                tainted.add(var)
                grew = True
        if not grew:
            break
    return tainted, stored


def _flow_possible(main: Unit, live: list[Unit], facts: dict | None = None) -> bool:
    """Can request data cross from the file into a hot dependency member, or can a dependency value end in a sink here?
    False means the merged run could not report anything beyond the single-file run (it is skipped, never cached as clean)."""
    if any(d.strong_src for d in live):
        return True
    text = main.text
    mem = []
    classes: set[str] = set()
    for d in live:
        if not _members(d):
            if not d.decls:
                return True  # top-level code that runs on include
            continue
        for m in _members(d):
            mem.append((d, m))
        classes |= {x[1].lower().rsplit("\\", 1)[-1] for x in d.decls}
    if SINK_RE.search(text) and any(m[0] in main.names for _d, m in mem):
        return True  # a value coming back from a dependency may end in this file's sink
    reach = _sink_params(mem)
    state_classes: set[str] = set()
    state_names: set[str] = set()
    for d in live:
        if any("*" in reach.get(nm, ()) for nm, _sb, _eb, _n, _h in _members(d)):
            state_classes |= {x[1].lower().rsplit("\\", 1)[-1] for x in d.decls}
            state_names |= {nm for nm, _sb, _eb, _n, _h in _members(d)}
    srcnames = {m[0] for d, m in mem if _returns_source(d, m) and m[0] in main.names}
    if srcnames and (SINK_RE.search(text) or _value_used(text, {m[0] for _d, m in mem} | set(main.funcs), srcnames)):
        return True  # a dependency method hands request data back to a caller that may use it
    if facts is not None and "ctx" in facts:
        from .security import call_taints
        srcret = {m[0] for _d, m in mem if _returns_source(_d, m)}
        for name, pos, state, _cls in call_taints(facts):  # the single-file run says which arguments carry request data
            if name in srcret and (pos or state):
                return True  # request data goes into a member that builds a request-derived value
            if name in state_classes or name in state_names:
                if pos or state:
                    return True
                continue
            rp = reach.get(name)
            if rp is None:
                continue
            if (state and "*" in rp) or (pos and "*" in rp) or (pos & {x for x in rp if x != "*"}):
                return True
        return False
    tainted, stored = _tainted_names(text)
    for m in CALL_ARGS_RE.finditer(text):
        name = m.group(1).lower()
        end = text.find(";", m.end())
        args = _split_args(text[m.end():end if end >= 0 else len(text)])
        if name in state_classes or name in state_names:
            if stored or any(_is_tainted(a, tainted) for a in args):
                return True  # state set at construction / by a factory can reach the object's sinks
            continue
        pos = reach.get(name)
        if pos is None:
            continue
        if stored and "*" in pos:
            return True
        for j, a in enumerate(args):
            if (j in pos or "*" in pos) and _is_tainted(a, tainted):
                return True
    return False


def _is_free_member(d: Unit, m: tuple) -> bool:
    head = d.data[m[1]:m[1] + 60].decode("utf-8", errors="ignore").split("(")[0]
    return head.lstrip().startswith("function") or "static" in head


def _returns_source(d: Unit, m: tuple) -> bool:
    """The member returns a value read from the request itself."""
    nm, sb, eb, _names, _hot = m
    key = ("src", nm, sb)
    hit = d.sinkinfo.get(key)
    if hit is None:
        text = d.data[sb:eb].decode("utf-8", errors="ignore")
        hit = d.sinkinfo[key] = bool(MEMBER_SRC_RE.search(text) and RETURN_VAR_RE.search(text))
    return hit


def _is_tainted(arg: str, tainted: set[str]) -> bool:
    return bool(TAINT_SEED_RE.search(arg)) or any(v in tainted for v in VAR_RE.findall(arg))


def _split_args(text: str) -> list[str]:
    """Top-level comma split of the text after a call's opening parenthesis (up to its closing one)."""
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return out


PARAM_LIST_RE = re.compile(r"function\s+&?\w+\s*\(((?:[^()]|\([^()]*\))*)\)", re.S)


def _member_sinks(text: str) -> tuple[list[str], dict[str, set[int | str]], list[tuple[str, str]]]:
    """(parameter names, variable -> parameters it derives from, [(called name, args text)] ) of one member.
    The variable map also carries '*' for `$this->...` values (state set elsewhere) used in a sink."""
    pm = PARAM_LIST_RE.search(text)
    params = VAR_RE.findall(pm.group(1)) if pm else []
    # parameter names only (skip default values): the first variable of each top-level comma part
    names: list[str] = []
    for part in _split_args(pm.group(1) + ")") if pm else []:
        v = VAR_RE.search(part)
        names.append(v.group(1) if v else "")
    body = text[pm.end():] if pm else text
    derive: dict[str, set] = {n: {i} for i, n in enumerate(names) if n}
    assigns = [(m.group(1), m.group(2), m.group(3)) for m in ASSIGN_RE.finditer(body)]
    for _ in range(3):
        grew = False
        for var, _tail, rhs in assigns:
            src: set = set()
            for v in VAR_RE.findall(rhs):
                src |= derive.get(v, set())
            if "$this->" in rhs:
                src.add("*")
            if src and not src <= derive.get(var, set()):
                derive.setdefault(var, set()).update(src)
                grew = True
        if not grew:
            break
    calls = []
    for m in CALL_ARGS_RE.finditer(body):
        end = body.find(";", m.end())
        calls.append((m.group(1).lower(), body[m.end():end if end >= 0 else len(body)]))
    return names, derive, calls


def _member_info(d: Unit, m: tuple):
    """(parameter names, variable -> parameters, calls, parameters reaching a sink) of one member, cached on its unit."""
    nm, sb, eb, _names, _hot = m
    hit = d.sinkinfo.get((nm, sb))
    if hit is None:
        text = d.data[sb:eb].decode("utf-8", errors="ignore")
        names, derive, calls = _member_sinks(text)
        reach: set = set()
        for sm in SINK_RE.finditer(text):
            e = text.find(";", sm.start())
            stmt = text[sm.start():e if e >= 0 else len(text)]
            for v in VAR_RE.findall(stmt):
                reach |= derive.get(v, set())
            if "$this->" in stmt:
                reach.add("*")
        hit = d.sinkinfo[(nm, sb)] = (names, derive, [(cn, _split_args(ca)) for cn, ca in calls], reach)
    return hit


def _sink_params(mem: list) -> dict[str, set]:
    """member name -> positions of the parameters that reach a sink inside it (or in a member it calls); '*' = state."""
    info = []
    reach: dict[str, set] = {}
    for d, m in mem:
        names, derive, calls, direct = _member_info(d, m)
        info.append((m[0], derive, calls))
        if direct:
            reach.setdefault(m[0], set()).update(direct)
    for _ in range(4):  # a parameter passed on to a member that reaches a sink
        grew = False
        for nm, derive, calls in info:
            for cn, cargs in calls:
                cp = reach.get(cn)
                if not cp:
                    continue
                for j, a in enumerate(cargs):
                    if j in cp or "*" in cp:
                        mine: set = set()
                        for v in VAR_RE.findall(a):
                            mine |= derive.get(v, set())
                        if mine and not mine <= reach.get(nm, set()):
                            reach.setdefault(nm, set()).update(mine)
                            grew = True
        if not grew:
            break
    return reach


# ------------------------------------------------------------------ merged run
def _members(u: Unit) -> list:
    """(name, start byte, end byte, names it calls) of every function / method with a body (nested ones belong to the outer)."""
    if u.members is None:
        from .common import parser
        out, last = [], -1
        try:
            for n in iter_nodes(parser.parse(u.data).root_node):
                if n.start_byte < last or n.type not in {"function_definition", "method_declaration"}:
                    continue
                body, nm = n.child_by_field_name("body"), n.child_by_field_name("name")
                if body is None or nm is None:
                    continue
                last = n.end_byte
                text = u.data[n.start_byte:n.end_byte].decode("utf-8", errors="ignore")
                names = {x.lower() for x in CALLED_RE.findall(text)} | {x.lower() for x in FN_CALL_RE.findall(text)} |                     {x.lower() for x in STR_NAME_RE.findall(text)}
                out.append((u.data[nm.start_byte:nm.end_byte].decode("utf-8", errors="ignore").lower(),
                            n.start_byte, n.end_byte, names,
                            1 if (SINK_RE.search(text) or HOT_SRC_RE.search(text)) else (2 if RETURN_VAR_RE.search(text) else 0)))
        except Exception:  # noqa: BLE001
            out = []
        u.members = out
    return u.members


def prune(deps: list[Unit], main: Unit) -> tuple[dict[str, bytes], bool, list[Unit]]:
    """Source of every dependency with the bodies of functions / methods nothing reaches blanked out (same line count).
    Reachable: named by the file, by a kept body of a dependency, or by a string (callbacks); constructors and magic
    methods always stay. Only removes code that cannot be called, so a flow can neither start nor end there."""
    needed = set(main.names)
    kept: dict[int, set] = {id(d): set() for d in deps}
    changed = True
    while changed:
        changed = False
        for d in deps:
            for i, (nm, sb, eb, names, hot) in enumerate(_members(d)):
                if i in kept[id(d)]:
                    continue
                if nm in needed or nm.startswith("__"):
                    kept[id(d)].add(i)
                    before = len(needed)
                    needed |= names
                    changed = changed or len(needed) != before or True
        # a dependency's own top-level code runs when it is included
        for d in deps:
            needed |= d.names if not _members(d) else set()
    main_sinky = bool(SINK_RE.search(main.text))  # a value returned by a dependency may end in this file's own sink
    # a reachable member nothing hot hangs off (it neither holds a sink / request read nor leads to one, and the file does not
    # call it itself) cannot start or end a flow: drop it, keeping the helpers a useful member calls (they may hold the controls)
    allm = [(d, i, m) for d in deps for i, m in enumerate(_members(d)) if i in kept[id(d)]]
    path = {(id(d), i) for d, i, m in allm if m[4] == 1 or (m[4] and main_sinky)}
    for _ in range(6):
        names = {m[0] for d, i, m in allm if (id(d), i) in path}
        more = {(id(d), i) for d, i, m in allm if (id(d), i) not in path and m[3] & names}
        if not more:
            break
        path |= more
    down = set()
    for d, i, m in allm:
        if (id(d), i) in path:
            down |= m[3]
    for _ in range(4):
        more = set()
        for d, i, m in allm:
            if m[0] in down:
                more |= m[3]
        if more <= down:
            break
        down |= more
    for d, i, m in allm:
        if (id(d), i) not in path and m[0] not in main.names and m[0] not in down and not m[0].startswith("__"):
            kept[id(d)].discard(i)
    # does the file reach into a dependency at all? (a function / method it names, or a dependency that runs code on include)
    direct = any(not _members(d) or any(i in kept[id(d)] and nm in main.names and not nm.startswith("__")
                                         for i, (nm, _, _, _, _) in enumerate(_members(d)))
                 for d in deps)
    # ...and can what it reaches hold a sink or a request source? (otherwise nothing can start or end a flow there)
    hot = any((not _members(d) and d.sinky) or any(i in kept[id(d)] and (h == 1 or (h and main_sinky)) for i, (_, _, _, _, h) in enumerate(_members(d)))
              for d in deps)
    direct = direct and hot
    out: dict[str, bytes] = {}
    # the file's own methods matter here only where they reach a kept dependency member (the single-file run covers the rest)
    reach = {nm for d in deps for i, (nm, _, _, _, _) in enumerate(_members(d)) if i in kept[id(d)] and not nm.startswith("__")}
    mmem = _members(main)
    if mmem:
        buf = bytearray(main.data)
        for nm, sb, eb, names, _ in mmem:
            if not (names & reach) and not nm.startswith("__"):
                buf[sb:eb] = bytes(c if c == 10 else 32 for c in main.data[sb:eb])
        out[str(main.path)] = bytes(buf)
    for d in deps:
        mem = _members(d)
        if not mem or len(kept[id(d)]) == len(mem):
            out[str(d.path)] = d.data
            continue
        buf = bytearray(d.data)
        for i, (nm, sb, eb, names, hot) in enumerate(mem):
            if i not in kept[id(d)]:
                buf[sb:eb] = bytes(c if c in (10,) else 32 for c in d.data[sb:eb])
        out[str(d.path)] = bytes(buf)
    # a dependency nothing reaches into (only constructors / magic methods survive) adds code and no flow
    live = [d for d in deps if not _members(d) or d.decls and any(x[0] in {"interface", "trait"} for x in d.decls) or
            any(i in kept[id(d)] and not nm.startswith("__") for i, (nm, _, _, _, _) in enumerate(_members(d)))]
    return out, direct, live


def merge(deps: list[Unit], main: Unit, data_of: dict | None = None) -> tuple[bytes, list[tuple[int, int, Path]]]:
    chunks: list[bytes] = []
    segs: list[tuple[int, int, Path]] = []
    line = 1
    for u in list(reversed(deps)) + [main]:
        data = (data_of or {}).get(str(u.path), u.data)
        if not data.endswith(b"\n"):
            data += b"\n"
        start = line
        n = data.count(b"\n")
        tail = b""
        if not data.rstrip().endswith(b"?>"):
            tail = b"?>\n"  # leave PHP mode so the next file's opening tag is legal
        chunks.append(data + tail)
        segs.append((start, start + n - 1, u.path))
        line += n + tail.count(b"\n")
    return b"".join(chunks), segs


def _where(segs, line: int):
    for a, b, p in segs:
        if a <= line <= b:
            return p, line - a + 1
    return None, line


SEV = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def analyze(path: Path, source: bytes, base: list[dict], options: dict | None = None, facts: dict | None = None) -> list[dict]:
    """Extra findings from running the per-file analysis over the file plus the project files it depends on.
    Returns findings of the file itself that the single-file run missed, and findings at lines of other files
    (`file` + `xfile` keys; the CLI routes them to that file's result)."""
    try:
        return _analyze(path, source, base, options or {}, facts)
    except RecursionError:
        return []
    except Exception:  # noqa: BLE001  (never break the scan)
        return []


def _may_cross(text: str, idx: Index, facts: dict) -> bool:
    from .security import call_taints
    reach = idx.reach()
    src_all = idx.sources()[0]
    for name, pos, state, cls in call_taints(facts, idx.methods | set(idx.functions) | idx.short):
        if name == cls and cls in idx.sinky_classes:
            return True  # `new X(request data)` where X holds a sink
        if cls and cls in idx.short:
            if (cls, name) in idx.cm_all:  # the class is known: only its own member counts
                if (cls, name) in idx.cm_sinky or (cls, name) in idx.cm_src or (idx.cm_calls.get((cls, name), set()) & idx.sinky):
                    return True
                continue
            if name in reach:  # inherited / trait member: by name
                return True
            continue
        if cls and not name_defined(idx, cls):
            continue  # a class the project does not define (framework / library): it cannot hold a project sink
        if name in reach or name in idx.sinky_classes or name in src_all:
            return True  # request data is handed to a project member that holds a sink (or calls one)
    if SINK_RE.search(text) and idx.methods & ({x.lower() for x in CALLED_RE.findall(text)} | {x.lower() for x in FN_CALL_RE.findall(text)}):
        return True  # a value coming back from the project may end in this file's sink
    src_all, src_free = idx.sources()
    called = {x.lower() for x in FN_CALL_RE.findall(text)} | {x.lower() for x in STATIC_CALLED_RE.findall(text)}
    names = (src_free & called) | (src_all & {x.lower() for x in THIS_CALLED_RE.findall(text)})
    return bool(names) and _value_used(text, idx.methods | set(idx.functions), names)  # request data comes back from one of these and is passed on


def _value_used(text: str, project: set[str], names: set[str]) -> bool:
    """A variable assigned from a call to one of `names` (or derived from it) is later an argument of a project member or
    part of a sink statement."""
    for m in ASSIGN_CALL_RE.finditer(text):
        if m.group(2).lower() not in names:
            continue
        rest = text[m.end():]
        derived = {m.group(1)}
        for _ in range(3):
            for am in ASSIGN_RE.finditer(rest):
                if am.group(1) not in derived and any(x in derived for x in VAR_RE.findall(am.group(3))):
                    derived.add(am.group(1))
        for cm in CALL_ARGS_RE.finditer(rest):
            if cm.group(1).lower() in project:
                e = rest.find(";", cm.end())
                if any(x in derived for x in VAR_RE.findall(rest[cm.end():e if e >= 0 else len(rest)])):
                    return True
        for sm in SINK_RE.finditer(rest):
            e = rest.find(";", sm.start())
            if any(x in derived for x in VAR_RE.findall(rest[sm.start():e if e >= 0 else len(rest)])):
                return True
    return False


def _analyze(path: Path, source: bytes, base: list[dict], options: dict, facts: dict | None = None) -> list[dict]:
    if len(source) > cf.MAX_FILE_BYTES:
        return []
    text = _decode(source)
    if not (INCLUDE_RE.search(text) or "::" in text or "new " in text or "->" in text or "(" in text):
        return []
    from ...projectfacts import walk_allowed
    root = _root_of(path, options)
    walk = walk_allowed() or not index_for_has_psr4(root)
    idx = index_for(root, walk)
    path = path.resolve()
    if facts is not None and "ctx" in facts and idx.walked and not _may_cross(text, idx, facts):
        return []  # the single-file run shows nothing request-fed going into, or coming back from, a project member
    main = build_unit(path, source)
    if main.bad:
        return []
    _derive_psr4(idx, main)
    deps = plan(main, idx, root)
    if not deps:
        return []
    if not (main.has_src or any(d.strong_src for d in deps)):
        return []
    if not _flow_possible(main, deps, facts):
        return []  # nothing request-shaped can reach a sink-bearing member (skipped, never cached: the single-file result stands)
    pruned, direct, deps = prune(deps, main)
    for _ in range(3):  # the run's cost grows faster than its size: shed the heaviest dependency until the live code fits
        live = {k: len(v) - v.count(32) - v.count(10) for k, v in pruned.items()}
        if sum(live.values()) <= MAX_LIVE_BYTES or len(deps) <= 1:
            break
        heavy = max(deps, key=lambda d: live.get(str(d.path), 0))
        deps = [d for d in deps if d is not heavy]
        pruned, direct, deps = prune(deps, main)
    if sum(len(v) - v.count(32) - v.count(10) for v in pruned.values()) > MAX_LIVE_BYTES:
        return []  # too big to analyse within the time budget: the single-file result stands
    if not direct or not deps or not _flow_possible(main, deps, facts):
        return []
    merged, segs = merge(deps, main, pruned)
    from .common import parser
    from . import security
    mroot = parser.parse(merged).root_node
    if mroot.has_error:
        return []
    found = security.analyze(mroot, merged, path, flow_only=True)
    have = {(f["rule"], f["line"]) for f in base}
    out: list[dict] = []
    seen: dict[tuple, int] = {}
    main_rel = _rel(path, root)
    hook = options.get("scope") == "diff"
    by_path = {u.path: u for u in deps}
    for f in found:
        if f["rule"] not in FLOW_RULES:
            continue
        p, ln = _where(segs, f["line"])
        if p is None:
            continue
        if p == path:
            if (f["rule"], ln) in have:
                continue
            f = dict(f, line=ln)
            out.append(f)
            continue
        key = (str(p), ln, f["rule"])
        if hook and (f["rule"], ln) in _own_keys(by_path[p]):
            continue  # the dependency reports this one on its own (a hook shows only what this edit adds)
        f = dict(f, line=ln)
        f["source"] = f"{f.get('source')} via {main_rel}"
        f["file"] = str(p)
        f["xfile"] = True
        if key in seen:
            if SEV.get(f.get("severity"), 0) > SEV.get(out[seen[key]].get("severity"), 0):
                out[seen[key]] = f
            continue
        seen[key] = len(out)
        out.append(f)
    return out


def _own_keys(u: Unit) -> set:
    """(rule, line) of the flow findings a dependency has on its own (single-file analysis), cached on its unit."""
    if u.keys is None:
        from .common import parser
        from . import security
        try:
            r = parser.parse(u.data).root_node
            u.keys = {(f["rule"], f["line"]) for f in security.analyze(r, u.data, u.path, flow_only=True)
                      if f["rule"] in FLOW_RULES}
        except Exception:  # noqa: BLE001
            u.keys = set()
    return u.keys


def _rel(p: Path, root: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.name
