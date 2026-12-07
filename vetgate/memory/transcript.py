"""Stream a Claude Code transcript (.jsonl) into a flat list of conversation events.

Only conversation content is kept (human turns, harness prompts, assistant text, tool calls and their results);
thinking, api blobs, data-flow records and attachments are dropped except the loaded instruction files (dedup corpus).
Origins: human = typed by the user; harness = a wrapper/script prompt (never confirms anything); model; tool.
"""
from __future__ import annotations

import json
from pathlib import Path

from .util import parse_ts

SKIP_PREFIX = ("<command-", "<local-command", "<system-reminder", "<task-notification", "<bash-", "Caveat:")


def _txt(c) -> str:
    if isinstance(c, str):
        return c
    return "\n".join(x.get("text", "") for x in c if isinstance(x, dict) and x.get("type") == "text")


def read_events(path, before: str | None = None):
    """-> (meta, events). meta: session, cwd, first, last, instructions (list of str). `before`: ISO ts cutoff."""
    cut = parse_ts(before) if before else None
    meta = {"session": Path(path).stem, "cwd": "", "first": "", "last": "", "instructions": [], "raw_chars": 0}
    ev: list[dict] = []
    calls: dict[str, dict] = {}
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for ln in f:
            meta["raw_chars"] += len(ln)
            try:
                d = json.loads(ln)
            except ValueError:
                continue
            ts = d.get("timestamp") or ""
            if cut and ts and (parse_ts(ts) or cut) >= cut:
                continue
            ty = d.get("type")
            if ts:
                meta["first"] = meta["first"] or ts
                meta["last"] = ts
            if d.get("cwd") and not meta["cwd"]:
                meta["cwd"] = d["cwd"]
            if ty == "attachment":
                a = d.get("attachment") or {}
                if a.get("type") == "instructions":
                    meta["instructions"] += [x.get("content", "") for x in a.get("files", []) if isinstance(x, dict)]
                continue
            if ty == "assistant":
                for b in d.get("message", {}).get("content", []):
                    if b.get("type") == "text" and b.get("text", "").strip():
                        ev.append({"k": "atext", "t": ts, "x": b["text"]})
                    elif b.get("type") == "tool_use":
                        e = {"k": "tool", "t": ts, "n": b.get("name", ""), "i": b.get("input") or {}, "id": b.get("id"), "r": None}
                        calls[b.get("id")] = e
                        ev.append(e)
                continue
            if ty != "user" or d.get("isMeta"):
                continue
            c = d.get("message", {}).get("content")
            if isinstance(c, list) and any(isinstance(x, dict) and x.get("type") == "tool_result" for x in c):
                for x in c:
                    if isinstance(x, dict) and x.get("type") == "tool_result":
                        e = calls.get(x.get("tool_use_id"))
                        if e is not None:
                            e["r"] = {"x": _txt(x.get("content", "")), "err": bool(x.get("is_error")), "t": ts,
                                      "tur": d.get("toolUseResult") if isinstance(d.get("toolUseResult"), dict) else None}
                continue
            text = _txt(c).lstrip("﻿").strip()
            if not text or text.startswith(SKIP_PREFIX):
                continue
            kind = (d.get("origin") or {}).get("kind")
            if kind == "human":
                ev.append({"k": "human", "t": ts, "x": text})
            elif kind is None and isinstance(c, str):
                ev.append({"k": "harness", "t": ts, "x": text})
    return meta, ev
