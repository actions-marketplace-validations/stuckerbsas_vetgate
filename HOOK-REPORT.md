# Graph Read hook (prototype, branch `graph-hook`)

Files: `vetgate/graph_hook.py` (hook), `hooks/graph_read_gate.py` (checkout wrapper), entry point `vetgate-graph-hook` (pyproject), `tests/test_graph_hook.py` (14 tests), `tools/hook_replay.py` (replay + latency).
Not installed anywhere. Tokens below = chars/4, plus 7 chars/line for the line-number prefix of every Read.

## 1. Hooks contract (https://code.claude.com/docs/en/hooks, fetched 2026-12-06; the last ~100k chars of the page, incl. the "Add context for Claude" section, were not readable by my fetch tool)
- PreToolUse input: `session_id`, `cwd`, `tool_name`, `tool_input`, `tool_use_id`. For Read: `file_path` (always absolute, `~`/relative already expanded), optional `offset`, `limit`.
- Output `hookSpecificOutput`: `permissionDecision` allow|deny|ask|defer, `permissionDecisionReason`, `updatedInput` (replaces the whole input), `additionalContext`.
- What the model sees: deny -> call blocked, Claude reads `permissionDecisionReason`. allow/defer -> reason only in the debug log. ask -> reason shown to the user. exit 2 -> stderr is the denial. Exit 0 with no output = no decision. Other exit codes and timeouts do not block the call.
- `additionalContext`: "added to Claude's context alongside the tool result". So the tool still runs.
- Consequence (key design fact): additionalContext cannot save tokens on a Read; the full file is read anyway and the outline is extra. `updatedInput` (adding limit) would change what the agent reads without it knowing: rejected (worse work). The only mechanism that can avoid the full read is deny-with-reason, so the hook denies once per file per session; the second plain Read passes untouched.

## 2. Design
- Matcher `Read`. Pass-through (no output, exit 0) when: `VETGATE_GRAPH_HOOK=0`; not Read; offset or limit present; extension not in .cs .ts .tsx .js .jsx .mjs .cjs .php; file size < 3 KB; no DB; file not in graph; no session_id; fewer than 300 lines; outline > 25% of file tokens; already denied this session; stale graph and refresh not finished in budget; any exception.
- DB: `<root>/.vetgate/graph.db` found upward from the file, or `VETGATE_GRAPH_DB` (+ `VETGATE_GRAPH_ROOT`).
- Freshness: compares file mtime/size to the DB row (sqlite only, no heavy imports). If different: `Graph.update([file])` (existing incremental path) with a SQL progress handler that aborts and rolls back past the deadline (default 300 ms from hook start, `VETGATE_GRAPH_HOOK_BUDGET_MS`). Aborted/failed refresh = silent pass (a stale outline would give wrong line ranges). Test shows the DB stays intact after an aborted refresh.
- State: `%TEMP%/vetgate-graph-hook/<sha1(session)>.txt`, one rel path per line, files older than 3 days purged.
- Output (deny reason), capped at 600 tokens, no prose beyond one header line:
```
outline Agent/src/Agent/Services/TaskExecutor.cs 10566L. Read offset/limit for the part you need; a second plain Read returns the whole file.
22-9876 class TaskExecutor
242-242 method TaskExecutor.IsAllowedHost(string host)
...
+120 more symbols (re-Read for the whole file)
```
- Config knobs: `VETGATE_GRAPH_HOOK=0`, `_MIN_LINES` (300), `_BUDGET_MS` (300), `_STATE`.
- Grep hook (item 4): NOT built. Grep goes through additionalContext only, which is purely additive (grep output still arrives); default grep output is already short (files_with_matches). By construction it adds tokens. Dropped per the golden rule.

## 3. Registering (do it by hand; nothing was installed)
`.claude/settings.json` (project) or user settings:
```json
{"hooks": {"PreToolUse": [{"matcher": "Read",
  "hooks": [{"type": "command", "timeout": 5,
    "command": "python C:/path/to/vetgate/hooks/graph_read_gate.py"}]}]}}
```
(or `vetgate-graph-hook` once installed). Env for a repo whose DB is elsewhere: `VETGATE_GRAPH_DB`, `VETGATE_GRAPH_ROOT`. Build the DB first: `vetgate graph build <root>`. Disable: `VETGATE_GRAPH_HOOK=0`.

## 4. Replay on a private monorepo (41 situations: 11 from the question set's symbols, 30 stratified-random methods across 6 file-size buckets)
Per situation: baseline = one full Read; hook = outline + 40-token round-trip overhead + Read of the symbol range (+-5 lines). No answer key; one symbol per situation.
Caveat: the sample is stratified, so big files are over-represented versus a natural file mix; the per-bucket table is the part to trust.

Threshold 300 (default): baseline 798k tokens, hook 57k, **-92.9% total**; median saving 4,523 tokens (82% of the read). With Claude Code's Read output cap modeled (25k tokens per read): 418k -> 57k, **-86.4%**, median -82%. Hook fired in 25/41.
Total saved by threshold: 100 -> 94.9%, 200 -> 94.1%, 300 -> 92.9%, 400 -> 91.4%, 600 -> 89.1%.

Per bucket (hook fires, single symbol needed), and break-even = max share of reads that need the WHOLE file before the hook loses tokens:
| lines | n | median full | median saving | loss if whole file needed | break-even |
|---|---|---|---|---|---|
| <100 | 5 | 593 | 151 | 124 | 55% (1 of 5 costs more) |
| 100-300 | 9 | 2,109 | 1,551 | 256 | 86% |
| 300-600 | 7 | 5,525 | 4,216 | 586 | 88% |
| 600-1500 | 8 | 13,466 | 12,184 | 589 | 95% |
| >1500 | 10 | 44,596 | 43,253 | 596 | 99% |
Where the hook costs more: whole file needed anyway (loses outline+40 = ~120-600 tokens, plus one extra turn), and files <100 lines (single-symbol case already loses in 1 of 5). Single-symbol cases at >=300 lines: 0 of 25 cost more. Threshold 300 chosen (not 150-200): the 100-300 bucket gains only ~1.3% extra total and its break-even is lowest among kept buckets; golden rule favors the safe side. 100-300 can be opted into with `_MIN_LINES`.
Not measured: how often agents really need the whole file, multi-symbol reads (each extra range read costs a tool call), and whether reading only a range hurts quality (outline has no fields/usings/imports; the model may miss context it would have seen in a full read). Extra turn latency is not in the token numbers.

## 5. Latency (Windows, 40 random C# files >=400 lines, subprocess per call, whole process incl. Python start)
- Deny with outline: p50 148 ms, p95 206 ms. Python startup alone on this machine: p50 91 ms, p95 145 ms -> hook adds ~55 ms.
- Second read of same file (silent): p50 129 ms, p95 167 ms. Small file (silent, no DB opened): p50 124 ms, p95 145 ms.
- Stale file (DB row invalidated on a DB copy, 20 files of 400-3000 lines): wall p50 429 ms, p95 480 ms; only 9/20 got an outline, the rest hit the 300 ms budget (counted from hook start, after Python startup) and passed silently with the update rolled back (so every Read of that file pays the failed attempt again until the DB is refreshed). On this machine the tree-sitter import + update does not reliably fit 300 ms; with a fresh DB it is never reached. Keep the DB fresh out of band (post-edit hook / `vetgate graph update` / git hook), or raise `VETGATE_GRAPH_HOOK_BUDGET_MS` to ~600 knowing each stale first read gets ~0.3 s slower.
- An earlier run saw 549 ms / 851 ms outliers on the silent paths while the machine was busy; not reproduced on rerun.

## 6. Recommendation
Enable as an opt-in trial on repos with a graph DB, threshold 300, deny-once. Savings are large and consistent on big files (the token cost is bounded at ~600 per fired read, gain median ~4.5k), and nothing is ever blocked twice. Do NOT make it default until a real A/B on agent sessions checks (a) task success and (b) how often the model re-reads whole after the outline. Open improvements: add fields/imports line to the outline; keep the DB fresh via the existing post-edit hook; Grep/where hook stays off.
