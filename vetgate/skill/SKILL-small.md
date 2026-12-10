---
name: vetgate
description: Local tools for this repo. Use them BEFORE grep or reading whole files to find code, callers, tables and tests; and to check changed code before saying a task is done.
---
<!-- written by `vetgate init --profile small`; re-running init refreshes this file -->

# vetgate

`vg` below means `{VG}`.

## Find code first, then read only the lines it gives
Tools of the `vetgate` MCP server:
- `find_definition(name)`: file and line range of a function or class.
- `who_calls(name)`: the lines that call it.
- `table_schema(table)`: columns of a table and the code that reads or writes it.
- `affected_tests(name)`: the tests to run after changing it.

## Before you say "done"
- Run `vg --diff --focus all --format compact` and fix every `H` or `M` line.
- If the pre-edit hook says a function already exists, call that one instead of writing a new one.
