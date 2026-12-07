# vetgate memory: report

Prototype of `vetgate memory distill | show | confirm | reject | check | import | digest | stats` (package `vetgate/memory/`, tests `tests/test_memory.py`, measurements `tools/memory_eval.py`). Storage is JSONL (`items.jsonl`, `sessions.jsonl`), default dir `.vetgate/memory` (gitignored). No network, no LLM in the pipeline.

## Design in one screen

- **Types**: fact, decision, rule (business), preference, task. Status `proposed | confirmed | rejected`; evidence for confirmed: `user` (user's own words), `code` (literals found in the anchored file by `check`), `tool` (a command really ran).
- **Origin** per item: session, timestamp, who = `user | harness | model | tool`. Wrapper prompts (`harness`) never confirm anything. A bare "si" approves the model's *offered action* ("user approved: ..."), never the model's claims.
- **Deterministic sources**: human turns (preference / rule / decision cues), AskUserQuestion answers, short assents, wrapper-prompt rules, navigation Q&A (file:lines answers), final assistant text of each turn (rule/fact/task sentences, always `proposed`), commands that ran and worked, error->fix pairs, blocked-action gotchas, files edited.
- **Safeguards**: model claims stay `proposed` and are hidden by `show` unless `check` finds the literals they name in the anchored code (then `confirmed(code)`: only `where:` navigation answers, whose per-anchor identifiers must appear inside the anchored line range; a literal in a file proves a location, not a claim, so model rules/causes/tasks are NEVER code-confirmed); contradictions flagged on both items (`!c:id`), a proposed loser against a confirmed item is hidden; anchors = path + file hash + line-range hash, block relocation if it moved, stale if changed/missing; per-item TTL (volatile items 2 days, tasks 14, facts 30-180, rules/prefs none); `show` never loads stale, expired or rejected items; dedup against CLAUDE.md / loaded instruction files so memory does not repeat them.
- **show**: rank = type weight + confirmation + recency + corroboration + relevance to `--for <path|topic>` - conflict - "touched" penalty; greedy pack under `--max-tokens` (chars/4, hard cap, tested). Line format: `F+c <id> <text> @file:a-b#Symbol !c:<id> <date>`.
- **Graph link** (optional): if `.vetgate/graph.db` exists, anchors carry the enclosing symbol (`#beta`); without it everything works (tested both ways).
- **LLM step is pluggable**: `distill --refiner module:fn(items, digest)`, `memory digest <transcript>` (compact input for a model), `memory import items.jsonl` (LLM-written items, enter as model-origin `proposed`). Target output of the LLM step, done offline by hand on the real interactive session (7 items): `MEMORY-REPORT.private.md` (untracked; real content). `docs/memory-sample-llm-refined.jsonl` is a synthetic example of the import format.

### Security fix (review finding)
`import` used to confirm an item when its `quote` was *any substring* of any human turn (memory poisoning with "yes"). Now a quote confirms only if: >=8 words and >=40 chars, matched on word boundaries inside ONE human turn, and >=60% of the item's words are in the quote. Business **rules are never auto-confirmed**: only `vetgate memory confirm <id>`. Tests: short quote, unrelated quote, non-word-bounded quote, rule never confirmed.

## Numbers (6 project transcripts)

| | tokens (chars/4) |
|---|---|
| raw transcript files | 2,283,459 |
| conversation content only (human, harness, assistant text, tool inputs/results) | 170,928 |
| `items.jsonl` (everything stored) | 12,573 |
| `show` default, budget 1200 (10 items) | 1,179 |
| `show` all incl. unverified (42 items) | 3,524 |

Items: **46**, all deterministic (0 llm; the 7 hand-made LLM-step sample items are separate and only in the private report).
- fact 32: confirmed(code) 10, confirmed(tool) 8, proposed 14
- rule 7 (all proposed: 6 harness, 1 model; 0 user), decision 4 (user), preference 1 (user), task 2 (proposed)
- stale 0, conflicts flagged 0 (no real contradictions in this corpus; covered by a synthetic test)
- default `show` hides 23 unverified + 4 low-value (edited files, bare approvals) items; model-stated tasks are unverified so hidden too.
- dedup against CLAUDE.md / loaded instruction files dropped **0** items on this real data (mechanism covered only by synthetic tests, applies to user items too). Not validated on real data.
- code confirmation: 10 upgrades, all `where:` items; no prose item was upgraded.

Corpus caveat: only 1 of 6 sessions has human turns (the interactive session: 14). The other five are harness-driven (3 planner batches, 2 identical 12-question navigation exams that ran concurrently, started 87 ms apart).

## Sample of 20 items (judged honestly)

The item-level table contains private project content and lives in the untracked `MEMORY-REPORT.private.md`. Aggregate verdict of 20 items sampled across types and sessions: **correct 10, stale-prone 5, trivial 4, wrong/mistyped 1**. Details: model prose sentences are the weak part (fragments, short-lived state such as dates, counts, "pending" notes); tool-run commands, blocked-action gotchas, code-verified locations and user words were correct; the one wrong item was a sentence fragment typed as a fact.

What default `show` (1200) actually loads, judged: 10 items = 1 preference (C), 2 user decisions (1 C, 1 stale: a directive already done in-session), 5 code-verified locations (C), 1 gotcha (C), 1 command (C): 9 of 10 useful, 1 stale. Before the last review round, bare approvals and model tasks (4 of the 20 sampled, all trivial or stale) also qualified for default `show`; they are now hidden unless relevant or `--proposed`. The model-sentence extractor is the main thing an LLM refiner should replace.

## "Would it have helped": hold-out

Hold-out = the LAST session in the given list, the second concurrent navigation exam (navigation exam, 19 distinct files Read/Grep'd, 0 questions to the user by construction: batch session). Memory from the other sessions, distilled deterministically only.

| memory built from | items | files explored that have a live item | covered by `show --for <file>` (1200) | covered by default `show` (1200) |
|---|---|---|---|---|
| other 4 (the concurrent twin excluded; **headline**) | 34 | **0 / 19** | 0 / 19 | 0 / 19 |
| other 5 (incl. the concurrent twin) | 46 | 19 / 19 | 18 / 19 | 6 / 19 |

The "with twin" row is not learning from the past: the twin ran the same 12 questions at the same moment. Honest headline: **0 of 19 rediscoveries covered, 0 of 0 user questions**; the loaded memory (510 tokens) was irrelevant to that session. Had a past session answered those questions, the verified-anchor facts would have covered it (the twin shows the mechanism works: 18/19 files via `--for`), at ~500 tokens per `--for` load.

Second hold-out, the only interactive session (14 human turns, subject: ticket triage, release rollout, pipeline repair), memory from the other five: 0 files (it explored through shell commands), 0 of 6 executed commands in memory, 0 of its decisions present. Expected: the other five are about unrelated work (code navigation, planner batches). Loading memory there cost ~1,130 tokens for nothing; with `--for <task path>` the off-topic load drops to preferences/rules only.

Conclusion for the owner's golden rule: on this corpus the net gain is zero or slightly negative if loaded blindly. The mechanism pays only when (a) sessions overlap in topic, (b) loading is gated by `--for`. Recommend: always call `show --for <task>` and skip loading when nothing relevant matches; validate on a corpus of sessions about the same project area before claiming a saving.

## Known weaknesses

- Anchors bind to the file as it is at distill time, not as the model saw it; distill soon after the session.
- Volatile detection is regex-based (counts, versions, "hoy"); dates like "alrededor del 09-12" slip through.
- Rule/fact sentences from model prose are shallow; the pluggable refiner/import path is the intended upgrade. Contradiction detection is lexical (overlap + negation/number differences) and untested on real data (none occurred).
- Commit trailer: the task asked for `Co-Authored-By: Claude Opus 5.5`, the session attribution reminder said Sonnet 5.5. I used the task's explicit trailer.
