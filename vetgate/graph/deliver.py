"""Delivery layer: freshness + agent integration around the generic CLI. Everything here wraps `cli.parser()` / `cli.run_query`,
so new query commands or flags added there work through the MCP server and the staleness guard unchanged."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

CMDS = {"hooks", "mcp", "instructions", "bg"}
HELP = {
    "hooks": "install|uninstall|status git hooks (post-merge/checkout/rewrite) that refresh the graph in the background; existing hooks are kept",
    "mcp": "MCP stdio server exposing the query commands as tools (one `graph` tool by default)",
    "instructions": "print the usage block (<=120 tokens) for CLAUDE.md / AGENTS.md; writes nothing",
    "bg": "internal: background refresh worker",
}

INSTRUCTIONS = """Code graph (vetgate graph, MCP or CLI): use before grep/whole-file reads.
where X | callers X | callees X | file P | route R | table T (readers/writers, UI) | path FROM T (UI->API->DB) | tests X | suspects TEST (failing test->files).
Batch: q "where X" "callers Y" "table T" = several queries in ONE call; ask all you need at once.
Exact lines given: read only those ranges. ~ and ? = guesses: verify those lines. +N unresolved: --all. !stale: read the file.
"""


def add_query_flags(sp):
    sp.add_argument("--fmt", choices=["default", "sig"], default="default",
                    help="sig: each hit shows its definition line as written plus the exact call line, instead of the synthesized signature")
    sp.add_argument("--no-fresh", action="store_true", help="skip the stale-file check (and its re-index) for this query")


def register(sub):
    h = sub.add_parser("hooks", help=HELP["hooks"], description=HELP["hooks"])
    h.add_argument("action", choices=["install", "uninstall", "status"])
    h.add_argument("repo", nargs="?", default=".")
    m = sub.add_parser("mcp", help=HELP["mcp"], description=HELP["mcp"])
    m.add_argument("--root", help="project root (default: nearest .vetgate/graph.db above cwd)")
    m.add_argument("--db")
    m.add_argument("--tools", choices=["one", "split", "grep", "simple"], default="one", help="one `graph` tool (smallest tools/list, default), one tool per command, `graph` + a Grep-compatible `search` that prepends graph facts, or four plain tools for small models (find_definition, who_calls, table_schema, affected_tests)")
    sub.add_parser("instructions", help=HELP["instructions"], description=HELP["instructions"])
    b = sub.add_parser("bg", description=HELP["bg"])
    b.add_argument("root"); b.add_argument("--full", action="store_true")


def query(g, a, run_query) -> str:
    """run_query with the staleness guard and the optional sig format."""
    from . import fmt, fresh
    sig = getattr(a, "fmt", "default") == "sig" and getattr(a, "format", "text") == "text"
    if sig:
        fmt.ENRICH = fresh.enricher(g.root)
    try:
        return fresh.guarded(g, a, run_query)
    finally:
        if sig:
            fmt.ENRICH = None


def run(a) -> int:
    if a.cmd == "instructions":
        sys.stdout.write(INSTRUCTIONS)
        return 0
    if a.cmd == "bg":
        from . import bg
        return bg.main([a.root] + (["--full"] if a.full else []))
    if a.cmd == "mcp":
        from . import mcp
        return mcp.serve(a.root, db=a.db, split={"split": True, "grep": "grep", "simple": "simple"}.get(a.tools, False))
    from . import githooks
    try:
        res = getattr(githooks, a.action)(Path(a.repo))
    except (RuntimeError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    print(f"{a.action}: " + (", ".join(res) if res else "none"))
    return 0
