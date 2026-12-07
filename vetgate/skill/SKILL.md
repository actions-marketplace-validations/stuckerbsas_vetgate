---
name: vetgate
description: Local, deterministic toolkit for this repo. Use BEFORE grep or reading whole files to find where code, callers, routes, tables and migrations are (code graph); BEFORE writing a new helper to reuse an existing one; to run builds/tests with condensed output; to search past sessions; and to vet changed code (security, LLM leftovers) before saying a task is done or committing.
---
<!-- written by `vetgate init`; re-running init refreshes this file -->

# vetgate

`vg` below means `{VG}` (how vetgate runs on this machine). Everything is local and takes milliseconds to a few seconds.

## 1. Find code: graph first, grep after
MCP tool `graph` (server `vetgate`), or the CLI `vg graph <cmd> <target>`:
{GRAPH}
- Before a schema change: `table T` lists T's migrations and the folder and naming for the new one.

## 2. Reuse helpers
- A pre-edit hook stops an edit that adds a function that already exists. It names `X` at `path:line`: call `X` instead of rewriting it. If it really is different, say why and repeat the edit.
- Check by hand: `vg dupes check path/to/File.cs`.

## 3. Builds and tests: condensed output
`vg run -- <command>` (e.g. `vg run -- dotnet test`, `vg run -- npm test`): it prints the failures and a summary, keeps the full log, and returns the command's exit code. Use `--raw` only when the summary is not enough.

## 4. Past sessions
`vg sessions search "query" [--file path] [--error text]` finds how something was solved before; `vg sessions show <sid6> --around <msg>` drills in.

## 5. Vet the code before "done"
- After each edit, a post-edit hook already reports new findings in the edited file.
- Before saying a task is done, or before a commit: `vg --diff --focus all --format compact`.
- `H`/`M` block: fix them, or for a verified false positive add `// vetgate-ignore: RULE -- <why it is safe>` and say so. `L`: fix only the ones on lines you touched.
- Exit code 1 means findings remain. The gate is a pre-filter: it does not replace reasoning about authorization or business logic.
