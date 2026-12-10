"""Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0: initialize, tools/list, tools/call, ping). Hand written: the `mcp`
package is optional and this needs nothing else. Tools are the graph query commands; a call is translated to the CLI argv and
parsed by the same parser, so flags and output are identical to `vetgate graph <cmd>`."""
from __future__ import annotations

import io
import json
import sys
from contextlib import redirect_stderr
from pathlib import Path

SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")
TOOLS = {
    "where": "Find where a symbol is defined: file, line range, signature; for a type also where the DI container registers it and with which implementation.",
    "callers": "Who calls a symbol (file, lines). ~/? marks: unsure, verify.",
    "callees": "What a symbol calls. ~/? marks: unsure, verify.",
    "file": "Outline of one file: line ranges and signatures.",
    "route": "HTTP route by 'VERB /path' substring: handler, tables, UI callers.",
    "table": "DB table: mapping, who reads/writes it (cols), routes and UI screens.",
    "path": "Chain from route/file/symbol (target) to table (to), exact line per hop.",
    "show": "Source code of a symbol.",
    "tests": "Tests covering a symbol, plus the command to run them.",
    "suspects": "Failing test (Class.Method or file) -> production files it exercises, best first.",
    "context": "Before editing a symbol/file: outline, DTO fields, tables+columns, tests in one call.",
    "contract": "Route or table: SQL columns | backend entity/DTO | TS interface, side by side.",
}
_PROPS = {"target": {"type": "string"}, "queries": {"type": "array", "items": {"type": "string"}}, "to": {"type": "string"}, "all": {"type": "boolean"}, "depth": {"type": "integer"}, "sig": {"type": "boolean"}, "root": {"type": "string"}}
SCHEMA = {"type": "object", "required": ["target"], "properties": _PROPS}
ONE_DESC = ("Code graph: where=definition, callers/callees=in/out calls, file=outline, route/table/path (to=table), show=source, tests, suspects=failing test->files, context=DTO+cols+tests, contract=SQL|DTO|TS. "
            "queries=[\"where X\",\"callers Y\"] = several in ONE call. ~/? = unsure, verify. all=unsure edges, sig=code, root=repo.")


SEARCH_TOOL = {"name": "search", "description": (
    "Text/regex search over the project files (use instead of Grep; same parameters). When the pattern names a symbol, "
    "table or route, the answer starts with 'graph:' lines: definition with line range, call sites, table writers/readers. "
    "Use those lines before searching again or reading whole files."),
    "inputSchema": {"type": "object", "required": ["pattern"], "properties": {
        "pattern": {"type": "string", "description": "regex"}, "path": {"type": "string"}, "glob": {"type": "string"},
        "type": {"type": "string"}, "output_mode": {"enum": ["files_with_matches", "content", "count"]},
        "-i": {"type": "boolean"}, "-n": {"type": "boolean"}, "-A": {"type": "integer"}, "-B": {"type": "integer"},
        "-C": {"type": "integer"}, "head_limit": {"type": "integer"}, "offset": {"type": "integer"}, "multiline": {"type": "boolean"},
        "root": {"type": "string", "description": "repo folder to search (default: the server's repo)"}}}}


# `--tools simple` (init --profile small): four plain tools, one string argument each, for small models.
SIMPLE = {
    "find_definition": ("where", "name", "Where a function/class/method is defined: file and exact line range."),
    "who_calls": ("callers", "name", "Which code calls this function/method: file and exact lines."),
    "table_schema": ("table", "table", "A database table: columns, migrations, and the code that reads or writes it."),
    "affected_tests": ("tests", "name", "Tests that cover this function/class, and the command to run them."),
}


def tool_list(split=False):
    """One `graph` tool (cmd enum, smallest tools/list) or one tool per command (`--tools split`); `grep` adds `search`;
    `simple` = the four plain tools of the small profile."""
    if split == "simple":
        return [{"name": n, "description": d, "inputSchema": {"type": "object", "required": [arg], "properties": {arg: {"type": "string"}}}}
                for n, (_, arg, d) in SIMPLE.items()]
    if split == "grep":
        return tool_list(False) + [SEARCH_TOOL]
    if split:
        return [{"name": n, "description": d, "inputSchema": SCHEMA} for n, d in TOOLS.items()]
    return [{"name": "graph", "description": ONE_DESC, "inputSchema": {"type": "object", "required": [],
            "properties": {"cmd": {"enum": list(TOOLS)}, **_PROPS}}}]


class Server:
    def __init__(self, root=None, db=None, split=False):
        self.root, self.db, self.split = root, db, split
        self._gs = {}   # root key (None = the server's own repo) -> open Graph

    def graph(self, root=None):
        """The server's graph, or (root given) the graph of the repo holding that folder: nearest .vetgate/graph.db at or above it."""
        key = str(Path(root).resolve()) if root else None
        if key not in self._gs:
            from .cli import open_graph
            if key is None:
                self._gs[None] = open_graph(self.root, self.db)
            else:
                from .store import Graph, find_db
                if not Path(key).is_dir():
                    raise FileNotFoundError(f"root {root!r} is not a folder")
                db = find_db(Path(key))
                if db is None:
                    raise RuntimeError(f"no .vetgate/graph.db in or above {key}: run `vetgate graph build {key}`")
                self._gs[key] = Graph(db.parent.parent, create=False)
        return self._gs[key]

    def _drop(self, root=None):
        g = self._gs.pop(str(Path(root).resolve()) if root else None, None)
        if g is not None:
            try:
                g.close()
            except Exception:  # noqa: BLE001
                pass

    def call(self, name, args) -> tuple[str, bool]:
        from .cli import parser, run_query
        from . import deliver
        if name == "search" and self.split == "grep":
            from . import search as S
            try:
                g = self.graph(args.get("root"))
                return S.search(str(g.root), g.db, args), False
            except (RuntimeError, FileNotFoundError) as e:
                self._drop(args.get("root"))
                return f"Error: {e}", True
        if self.split == "simple":
            if name not in SIMPLE:
                return f"unknown tool {name}", True
            cmd, arg, _ = SIMPLE[name]
            args = {"target": str(args.get(arg) or args.get("target") or "")}
            name = cmd
        elif args.get("queries"):
            from .cli import run_batch
            try:
                return run_batch(self.graph(args.get("root")), [str(q) for q in args["queries"]][:12]), False
            except (RuntimeError, FileNotFoundError) as e:
                self._drop(args.get("root"))
                return f"Error: {e}", True
        if name == "graph" and self.split not in (True, "simple"):
            name = args.get("cmd")
        if name not in TOOLS:
            return f"unknown tool {name}", True
        argv = [name, str(args.get("target", ""))]
        if args.get("to"):
            argv.append(str(args["to"]))
        if args.get("all"):
            argv.append("--all")
        if args.get("depth") is not None:
            argv += ["--depth", str(int(args["depth"]))]
        if args.get("sig"):
            argv += ["--fmt", "sig"]
        err = io.StringIO()
        try:
            with redirect_stderr(err):
                a = parser().parse_args(argv)
        except SystemExit:
            return err.getvalue().strip().splitlines()[-1] if err.getvalue().strip() else "bad arguments", True
        try:
            return deliver.query(self.graph(args.get("root")), a, run_query), False
        except (RuntimeError, FileNotFoundError) as e:
            self._drop(args.get("root"))
            return f"Error: {e}", True
        except Exception as e:  # noqa: BLE001
            return f"Error: {e!r}", True

    def handle(self, msg: dict):
        mid, method = msg.get("id"), msg.get("method")
        params = msg.get("params") or {}
        if mid is None:   # notification (notifications/initialized, cancelled...): no response
            return None
        if method == "initialize":
            want = params.get("protocolVersion")
            return _ok(mid, {"protocolVersion": want if want in SUPPORTED else SUPPORTED[0], "capabilities": {"tools": {}},
                             "serverInfo": {"name": "vetgate-graph", "version": "1"}})
        if method == "ping":
            return _ok(mid, {})
        if method == "tools/list":
            return _ok(mid, {"tools": tool_list(self.split)})
        if method == "tools/call":
            text, bad = self.call(params.get("name"), params.get("arguments") or {})
            return _ok(mid, {"content": [{"type": "text", "text": text}], **({"isError": True} if bad else {})})
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"method not found: {method}"}}


def _ok(mid, result):
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def serve(root=None, stdin=None, stdout=None, db=None, split=False) -> int:
    if stdin is None and stdout is None:
        # MCP stdio is UTF-8. On Windows the console code page (cp1252...) would crash on the first non-ASCII
        # character of a code snippet and the client only sees "Connection closed".
        for s in (sys.stdin, sys.stdout):
            try:
                s.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, ValueError):
                pass
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    srv = Server(root, db, split)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            resp = srv.handle(msg) if isinstance(msg, dict) else None
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}}
        if resp is not None:
            stdout.write(json.dumps(resp, separators=(",", ":"), ensure_ascii=False) + "\n")
            stdout.flush()
    return 0
