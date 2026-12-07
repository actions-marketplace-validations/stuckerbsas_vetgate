# vetgate sessions: report

On-demand index over past Claude Code transcripts (`vetgate/sessions/`, tests `tests/test_sessions.py`, eval `tools/sessions_eval.py`). SQLite FTS5 (BM25), local only. Nothing is loaded unless the agent asks. Real examples are in the untracked `SESSIONS-REPORT.private.md`; this file has counts and synthetic examples only.

## What it does

- `index <dir>`: incremental by size+mtime, `<dir>/*.jsonl` only (non-recursive). Reuses `vetgate.memory.transcript`.
- Indexed per session: user messages (weight 2.0), answers the user gave to AskUserQuestion (1.4), model final answer per turn (1.0, shown as `[model-only]`), tool errors plus the fix that followed (1.3; "fix observed" only if a similar command later passed), commands with exit status (0.6), files read/edited with line ranges from the edit patch, optional enclosing symbol (`--graph <project>` reuses the vetgate graph DB). Anchors: `<sid6>@<message idx>`.
- Automated runner sessions (no human turn) are tagged `auto`, keep a deterministic record (first prompt, final answer, errors, files), weigh 0.7, and at most 2 per prompt template are shown.
- `search "q" [--file p] [--error text] [--since d] [--max-tokens N] [--no-auto]`: ranked, hard token cap (chars/4, tested at 60/150/400/1200). Error mode prefixes `DIFFERENT err` and withholds "fix(observed)" when no hit shares the error signature.
- `show <sid6> --around <idx>`: re-reads the local transcript, redacted, budgeted.
- `vetgate.sessions.api`: `sessions_search`, `sessions_show`, `TOOLS` (JSON schemas), `call_tool` for a later MCP wrapper.
- Secrets redacted at index and at print: private keys, JWT, `sk-`/`ghp_`/AKIA/Google/Slack keys, bearer/basic, `key=value` for password/token/secret/api key/connection strings, `--password x`, URL credentials, long high-entropy strings (file names and hashes kept). Best effort, not a guarantee.

## Numbers (real corpus)

The brief said 3.1 GB; the 1415 `.jsonl` files directly in the folder are **1.28 GB** (the rest is in subfolders, not indexed). 66 interactive sessions, 1349 automated (95%).

| | value |
|---|---|
| full index build | 21-29 s idle (55 s while other jobs ran) |
| index size | 11.5 MB (13.4 MB with 66 summaries) |
| docs | 9,264 (U 1782, A 3078, C 2456, E 587, Q 129, P 1344) |
| re-index, nothing changed | 0.01-0.02 s |
| re-index one changed transcript | 0.05-0.13 s median size, 0.5-1.8 s for the 72.8 MB one |
| search latency, full corpus | 14-49 ms |
| failed transcripts | 0 |

Note: the first-round numbers below (recall 7/13, 550 tokens) were measured before round 2; after the redaction/extraction fixes the same 30 targets give 8/13 and, with the `none` gate, 326 tokens on average.

## Retrieval eval (no leakage)

For each target, the index holds only sessions that ENDED before the target STARTED (concurrent ones excluded). 30 targets drawn at random (seed 7) from 35 eligible interactive sessions (first request >= 30 chars, edited a real file, >= 20 earlier sessions). Query = first user request. Relevant = an earlier session that edited >= 1 of the same files (scratch, CLAUDE.md and .gitignore excluded).

| | result |
|---|---|
| targets answerable at all (an earlier session edited a same file) | **13 / 30** |
| recall@5 on answerable | **7 / 13** (random 5: 0.4 expected; last 5 sessions: 1) |
| recall@5 over all 30 | 7 / 30 |
| recall@5 counting read-or-edit overlap | 14 / 30 |
| first relevant rank among returned (answerable) | median 2, found 9 / 13 |
| result tokens | mean 550, max 734 (budget 800) |
| citation check (top-5 of 10 queries: `show --around idx` contains the indexed text) | 47 / 47 |

Where it fails:
- Abstention: before round 2, all 17 no-antecedent targets returned 8 sessions; see the `none` gate in Round 2 (5 of 17 now return `none`).
- 6 of the 13 answerable targets were missed at top-5 (2 more were found at rank 6-8, 4 never returned). Not analysed one by one; first requests that only point to a file or are very short carry few topic words.
- Topic match is lexical (BM25 with crude stemming). Spanish synonyms and paraphrases miss. Relevance by file overlap undercounts "same feature, different files".
- Corpus is small and uneven: 66 interactive sessions, one project. Numbers are indicative, not general.

### Error queries (15)

10 answerable (an earlier session had the same normalized error signature) and 5 never seen before. Ground truth uses the same signature function as the optional boost, so the plain-BM25 row is the honest one.

| | bm25 only | bm25 + signature boost |
|---|---|---|
| answerable: top-1 is the same error | 9 / 10 | 10 / 10 |
| answerable: top-5 contains it | 10 / 10 | 10 / 10 |
| answerable: top-1 shows an observed fix for that error | 4 / 10 | 4 / 10 |
| never seen: top-1 still claims an observed fix | 2 / 5 | 0 / 5 |

Of 329 usable error docs, 48 had an earlier same-signature error and only 28 of those had an observed fix: the fix is often not recorded because the rerun was a different command. "Fix observed" means a similar command passed afterwards, not that the edit caused it.

## LLM summaries (opt-in, OFF by default)

- Interactive sessions only. The model sees a deterministic, redacted digest (user turns, answers to questions, final answers, errors+fixes, files edited, commands that worked; <= 9000 chars, per-section budgets when over) and never the raw transcript. Cached by digest hash; re-summarizes only changed sessions. Prompt asks for ~100 words, attribution user vs model, outcome, open tasks, tags.
- Backends: `claude -p --model haiku --output-format json --no-session-persistence --tools ""` in a neutral temp dir (existing login; writes no session file); OpenAI-compatible or Anthropic API via env; `module:fn`.
- Controls: `--limit`, `--max-cost` (default 0.5 USD), `--dry-run` (sends nothing), `config --summaries off`, env `VETGATE_SESSIONS_SUMMARIES=off`. No backend available = nothing sent. OFF by default (owner decision: no retrieval gain, about +30% tokens per result). Nothing is ever sent until the user runs `vetgate sessions config --summaries on`; that step prints the notice (what is sent, to whom, how to turn off) and is the explicit consent. `index` only summarizes afterwards if that switch is on; `summarize` while off prints how to opt in and sends nothing.
- Cost/time, 30 most recent interactive sessions: **0.057 USD, 324 s** (10.8 s each). Dry-run had estimated 0.12 USD (conservative). All 66 interactive sessions: 0.118 USD for the first pass, about 0.145 USD with the re-run of 12 digests after a digest change.
- Judged 15 summaries (random from the 30 newest) against the digest plus the sampled model/user lines: **correct 12, missing a key point 2, wrong/unsupported 1.** Caveats: I judged against the same digest the model saw (not every transcript line), and about 5 summaries contain details I could not verify from the digest. Missing: a 170-turn, 3-day session summarized only by its last stretch; one session whose second thread (a findings triage) was dropped. Unsupported: one summary said the model acted on tickets "which the user had not clearly asked for" and mentioned a permission denial, neither shown in the digest. Five of 66 summaries came back in English for Spanish sessions.
- Retrieval with vs without summaries (same 30 targets, prior-only summaries, 35.6 summarized prior sessions on average): recall@5 **7/13 vs 7/13** answerable, 14/30 vs 14/30 read-or-edit. **No measured gain**; result tokens rose from 550 to 719 because each line carries a summary snippet. Summaries are searched first (weight 3.0) and shown as `summary[model]` (`stale` if the session changed after summarizing). Their value here is readable context in a hit, not better ranking on this metric.

## Privacy and risks

- Masked before indexing, before printing and before any send to a summarizer: secrets (see above) plus emails (`<email>`), IPv4/IPv6 (`<ip>`), internal-looking hostnames (`*.local/.internal/.corp/.lan/.intranet/.home/.localdomain/.private/.ad/.intra`, `<host>`), phone numbers (`<phone>`), and the user segment of home paths (`C:/Users/<user>/`, `/home/<user>/`, `/Users/<user>/`; the rest of the path is kept). Dates, times, hashes, versions and file names are kept (tested). Still NOT masked: customer and company names, ticket text, free prose. Before this change, 1 of 66 digests had an email and 7 an IPv4 address.
- Summaries are off until `config --summaries on`; no backend available = nothing sent.
- Redaction audit on stored text (independent regexes for ghp_, sk-, JWT, AKIA, password=value, private keys): 0 leaks. A bug that skipped the file-extension guard in the long-token rule was found and fixed (it had mangled 24 of 5,883 stored paths into `[REDACTED].md`; 0 after).
- No transcript text, DB or real excerpt is committed (`.vetgate/`, `*.private.md` ignored; tests use synthetic transcripts).
- "Fix observed" is not "cause proven". Model-only claims are marked; a user "si" after a model proposal confirms the action, not the claim.
- Housekeeping: an early run wrote a scratch DB under a mistaken `C:\c\Users\...` path; the file was moved but the empty folder tree `C:\c` cannot be removed by the tooling (delete it by hand). Nothing was written into `~/.claude` or the project repo (`claude -p` ran with `--no-session-persistence`).

## Round 2 (owner follow-up): error fixes, "nothing relevant", privacy

**1. Error -> what fixed it.** The E record now stores: edits between the error and the fix (file + line range from the edit patch), the next successful run of a similar command (with its message index, `@idx`), and the last model message in between as `why[model@idx]` (labelled model, not user-confirmed). "Same error" is now: equal signature OR >= 0.75 word overlap of the key error line. Honest ground truth for 10 answerable queries (an earlier session with the same letters-only key error line; a different function from the ranker's, 48 such cases, 31 with an observed fix):

| 10 answerable error queries | |
|---|---|
| top-1 is a session with the same error | 8 / 10 (top-5: 10 / 10) |
| earlier occurrence had an observed fix (ground truth) | 7 / 10 |
| our top-1 shows an observed fix | **6 / 10** |
| shown fix names file + lines | 2 (most fixes are reruns with no edit in between) |
| shown fix has an explaining model message | 1 |
| every shown fix carries a rerun citation | 10 / 10 |

Failure modes: a "fix" is whatever similar command passed next (often a retried or corrected command, not a code change); permission-denied and tool-misuse errors have fixes that do not generalize.

**2. `none` gate.** Topic queries now return a one-line `none: ...` when no session passes BM25 score >= 34.65 AND query-word coverage >= 0.3 (a query that names a file the session touched always passes). The score threshold depends on corpus size, so the gate is off below 500 docs and on above (`min_score` / `min_cov` override). Calibrated with 2-fold cross validation on the 30 targets (13 with an antecedent, 17 without), thresholds restricted to a coarse grid:

| | result |
|---|---|
| cross-validated: `none` returned | 5 times, **5 / 5 correct** (no antecedent) |
| cross-validated recall@5 on the 13 with antecedents | 8 / 13, same as without the gate |
| final thresholds on the full corpus (in-sample, optimistic) | `none` on 5 of 17 no-antecedent targets (12 still get results), 0 wrong; recall@5 8 / 13 unchanged |
| mean result tokens | 326 (was 550) |

So the gate catches roughly 30% of no-antecedent queries and never fired on one with an antecedent in this sample; 12 of 17 still get weak results. "No antecedent" is judged by file overlap, so `none` precision is understated for features that moved to other files. Small sample, one project.

**3. Privacy and consent:** see above; summaries off by default, explicit `config --summaries on` is the consent step.

## Tests

`tests/test_sessions.py`: 24 tests on synthetic transcripts (extract, incremental/before, search, budget at four sizes, error mode incl. unseen error, file query, secrets never stored, redaction patterns, auto collapse, show, CLI, bad transcript, summaries: cached/stale/dry-run/off/no backend/redacted digest/max cost/notice once/bad model output). Full suite 881 passed; `test_crossfile.py` showed load-dependent flakiness while other jobs ran (passes alone, 4/4); `run_fixtures.py` all green.

## Recommendation

Use it as an on-demand lookup for errors (strong: 10/10 top-5, honest "DIFFERENT err" when unseen) and for "what touched file Y" (`--file`, exact). Use topic queries with care: 7/13 recall@5 on answerable cases and no abstention. Summaries: cheap (about 0.004 USD per session) and readable, but no retrieval gain measured; off by default. Validate on a larger, more homogeneous corpus before claiming savings.

Commit trailer: the task asked for `Co-Authored-By: Claude Opus 5.5`; the session attribution reminder said Sonnet 5.5. I used the task's explicit trailer, as the `memory` branch did.
