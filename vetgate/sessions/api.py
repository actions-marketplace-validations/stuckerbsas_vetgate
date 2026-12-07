"""MCP-friendly entry points: plain functions + JSON-schema tool specs. No server here; wrap `call_tool` in any MCP/tool runtime."""
from __future__ import annotations

from .search import search
from .show import show

DEFAULT_DB = ".vetgate/sessions.db"


def sessions_search(query: str = "", file: str | None = None, error: str | None = None, since: str | None = None,
                    max_tokens: int = 800, db: str = DEFAULT_DB) -> str:
    """Was X dealt with before? Returns compact ranked text with citations (<sid6>@<msg idx>)."""
    return search(db, query, file=file, error=error, since=since, max_tokens=max_tokens)["text"]


def sessions_show(sid: str, around: int = 0, max_tokens: int = 800, db: str = DEFAULT_DB) -> str:
    return show(db, sid, around, max_tokens)


TOOLS = [
    {"name": "sessions_search",
     "description": "Search past Claude Code sessions: was this already done / seen / decided? Ask only when useful. Returns <=max_tokens of ranked sessions with citations.",
     "input_schema": {"type": "object", "properties": {
         "query": {"type": "string", "description": "topic, task or question in natural language"},
         "file": {"type": "string", "description": "path or path suffix: sessions that touched it"},
         "error": {"type": "string", "description": "error message text: was it seen and fixed before"},
         "since": {"type": "string", "description": "ISO date lower bound"},
         "max_tokens": {"type": "integer", "default": 800}}}},
    {"name": "sessions_show",
     "description": "Drill into a cited session: sessions_show(sid='a1b2c3', around=41).",
     "input_schema": {"type": "object", "required": ["sid"], "properties": {
         "sid": {"type": "string"}, "around": {"type": "integer", "default": 0}, "max_tokens": {"type": "integer", "default": 800}}}},
]


def call_tool(name: str, args: dict, db: str = DEFAULT_DB) -> str:
    if name == "sessions_search":
        return sessions_search(db=db, **args)
    if name == "sessions_show":
        return sessions_show(db=db, **args)
    raise ValueError(f"unknown tool {name}")
