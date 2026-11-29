---
name: vetgate
description: Run the local deterministic security/quality vetgate on code you just wrote or changed (C#, Node.js/TypeScript, HTML/Vue/Svelte/JSX, Razor) before reporting work as done, committing, or asking for an expensive review. Use after editing .cs/.js/.ts/.tsx/.html files, before commits/PRs, and when asked to "check", "audit" or "review" changed code.
---

# vetgate

A fast local gate (milliseconds per file) that finds high-signal security issues and LLM leftovers with
deterministic, explainable rules. Each finding has `source` (where the data comes from), `guard` (the missing
control), `sink` (where it lands) and `reason` (why it is exploitable). It is a pre-filter: it does not replace
reasoning about business logic, authorization models or cross-file data flow.

## When to run

- After editing supported files: if the PostToolUse hook is installed you already get findings automatically.
- Before saying a task is done, before a commit, and before spawning reviewers:
  `vetgate --diff --focus all --format compact`
- On a single file you are reviewing: `vetgate path/to/File.cs --focus all --format text`

## How to act on results

1. `H`/`M` (high/medium) are blocking: fix them, or if it is a verified false positive add
   `// vetgate-ignore: RULE -- <why it is safe>` and mention it in your summary.
2. `L` (low) are hygiene: fix the ones on lines you touched; do not refactor unrelated legacy code.
3. Re-run the same command until medium+ is clean. Exit code 1 means findings remain.
4. The vetgate is intra-procedural: for SQL/command/path/URL sinks fed by helper methods, also read the helper.

## Commands

```
vetgate [paths] --focus security|debug|quality|practices|performance|all   (default: security, min-severity medium)
vetgate <repo> --diff [REF]          only files changed vs REF (default HEAD) + untracked
vetgate --files-from -               paths from stdin
vetgate ... --format compact|text|json|sarif
vetgate ... --disable RULE1,RULE2
```

Rule reference: `docs/rules/csharp.md`.
