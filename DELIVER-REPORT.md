# Graph delivery layer (branch graph-deliver)

Goal: graph always fresh, easy for any agent, zero extra tokens per tool call.
Measured on Windows 11, private monorepo DB (6460 files, 59 MB), scratch copies only (`.measure/`, not committed).

## What was built
| Piece | Where | Notes |
|---|---|---|
| Post-edit refresh | `graph/posthook.py`, `graph/bg.py`, 5 lines in `hook.py` | Queues the edited file, spawns a detached worker, returns. No stdout. Only if a `.vetgate/graph.db` exists above the file and the extension is indexable. `vetgate-hook` output unchanged (test). Standalone: `python -m vetgate.graph.posthook` (stdin payload). |
| Single worker | `graph/bg.py` | Queue file `.vetgate/graph.pending` + O_EXCL `graph.lock` (stale after 10 min). Holder drains until empty, so rapid edits coalesce. Low priority (BELOW_NORMAL / nice 19). |
| Git hooks | `graph/githooks.py`, `vetgate graph hooks install\|uninstall\|status [repo]` | post-merge, post-checkout, post-rewrite. Block inserted after the sh shebang of an existing hook (kept intact); non-sh hook is moved to `<name>.vetgate-orig` and chained. Idempotent. Uninstall restores the original bytes. Background `&`, never blocks git; no-op without a graph DB. |
| Staleness guard | `graph/fresh.py` (`deliver.query`) | After a query, files named in the result are stat-checked against the DB (mtime+size). Stale: re-index only those (max 25, 300 ms lock wait) and re-run; if that fails, appends `!stale <files> (graph older than file: verify by reading)`. `--no-fresh` skips. Cost ~1 ms. |
| MCP server | `graph/mcp.py`, `vetgate graph mcp [--root --db --tools one\|split]` | Hand-written stdio JSON-RPC (initialize, ping, tools/list, tools/call; protocol 2025-06-18/03-26/2024-11-05). `mcp` package not installed, not needed. Default: ONE tool `graph` (cmd enum + target/all/depth/sig). `--tools split`: 7 tools. Calls go through `cli.parser()` + `run_query`, so new commands/flags reach MCP by adding them to the enum/props only. |
| Instructions | `vetgate graph instructions` | Prints ~110 tokens. Writes nothing anywhere. |
| `--fmt sig` | `fmt.ENRICH` hook (2 lines in `render`), `fresh.enricher` | Head = definition line as written (skips attributes/decorators/comments), plus `  L<n>: exact call line`. Items carry optional `at=(path,line)`; callers/callees set it. Any future output with (start, exact line) works. |

## Merge-conflict surface in files the other agent likely touches
`cli.py`: +1 import, `deliver.add_query_flags(sp)` in `common()`, `deliver.register(sub)`, a dispatch `if`, `run_query` call -> `deliver.query(g, a, run_query)`, `at` on callers/callees items (4 lines). `fmt.py`: `ENRICH` global + 2 small blocks in `render`. Everything else is new files.

## Numbers (p50 / p95)
| Metric | Result |
|---|---|
| Post-edit hook, standalone process (python start + queue + spawn) | 163 / 185 ms (bare `python -c pass` here: 107 / 149 ms) |
| Same cost inside the existing `vetgate-hook` process (touch + spawn only) | ~0.5 ms touch + ~3 ms spawn |
| Existing vetgate hook total (unchanged gate work) | 938 / 1357 ms |
| Edit -> graph updated (queue drained, 1 file, full private monorepo DB) | 494 / 577 ms |
| Git hook: full incremental update, tree where 90 files differed from DB (50 forced + drift) | 8.3 s in background (re-resolved 112k refs; no-op scan 0.2 s) |
| MCP call, warm: where / file | 2.1 / 3.2 ms |
| MCP call, warm: callers / callees | 34 / 48 ms, 40 / 45 ms |
| MCP initialize (process start) | ~146 ms once |
| Cold CLI `graph where` for comparison | 165 / 173 ms |
| Stale guard overhead per query | ~1 ms (25.3 vs 24.3 ms p50) |
| `tools/list` size, default one tool | 560 chars, ~140 tokens (7-tool first draft was ~700 tokens, so `one` is default) |
| Instructions block | ~110 tokens |

`--fmt sig` on `callers NewAuditEntry` (private monorepo, 10 callers truncated by budget): 729 tokens vs 743 default; shows real definition + call line.

## Design decisions
- Hook never updates in-process: python+tree-sitter import alone exceeds the 300 ms budget, and killing a writer mid-transaction (journal MEMORY, synchronous OFF) risks corrupting the DB. Hook = fire-and-forget; the staleness guard covers the ~0.5 s window.
- Nothing is injected on Read/Edit, so no per-call token cost. The MCP tool list (~140 tokens) and the optional CLAUDE.md block (~110) are the only fixed costs, both opt-in.
- Marks `~`/`?` stay in all outputs; the instruction tells agents to verify only those lines.

## Not done / caveats
- No A/B of agent behaviour (needs Sonnet runs; out of scope here).
- Git hook uses the Python that ran `install` (absolute path) with fallback to `vetgate` on PATH; reinstall if the venv moves.
- Windows detached spawn verified; the posix branch (`start_new_session`, `os.nice`) is untested here.
- Nothing installed in real settings or repos; tests use temp repos.
- Wiring to enable: add `vetgate graph mcp --root <repo>` as an MCP server; add `python -m vetgate.graph.posthook` as PostToolUse (or rely on `vetgate-hook`, which already calls it); `vetgate graph hooks install <repo>`.
