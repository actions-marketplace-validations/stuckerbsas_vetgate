# vetgate run: output condenser

`vetgate run [--max-tokens N] [--log-dir D] [--tool T] [--raw] [--timeout S] -- <command...>`

Runs the command, saves the full merged output to a log, prints a compact summary. Exit code = the command's.
Tokens everywhere = chars/4 (same convention as `vetgate graph`).

## Output format
```
exit=1 FAIL pytest 6 failed, 4 passed, 1 skipped, 1 error 0.6s full=<path>
tests/test_a.py
  L16 test_exception_stack
      ValueError: invalid literal for int() with base 10: 'zz'
      > calc.parse("zz")
      @ pkg/calc.py:5 in parse  > return _conv(s)
      @ pkg/calc.py:8  > return int(s)
```
- Failures grouped by file, `L<line>[:col]`, name/code, minimal message, relevant frames (library/framework frames dropped, the raise site always kept), failing source line.
- Identical issue at 3+ places: one entry plus `also: file:l1,l2; file2:l3` (never clipped; over 40 places adds `+N more in full log`).
- Warnings: counted, top codes; listed only when 5 or fewer.
- Hard cap `--max-tokens` (default 1200): every failure gets a minimal line first, details are added while budget lasts, then `+N more failures not shown ... see full log`; `details trimmed for N failures` is printed when message/frames were cut; a final clamp keeps the total at or under the cap exactly (`+N more lines in full log`). Tests assert `tokens(out) <= cap` for every scenario at caps 60/120/250/600.
- Too many failures to list: grouped by root cause (`x50 in 3 files <message>`, `values:` = distinct short quoted names, 3 `e.g.` locations; `[details differ per member; first shown]` when member messages differ), biggest cause first.
- Safety nets: adapter finds nothing but exit != 0 -> generic fallback; condensed not smaller than raw -> generic; adapter exception -> generic.
- Generic fallback: strips ANSI, resolves `\r` progress redraws, drops spinners/progress/restore noise, dedupes repeats (`(xN)`), keeps error/warn/fail/stack lines with 2 lines of context + head 6 + tail 25; small outputs pass through untouched.

## Layout
- `vetgate/condense/`: `model.py` (Issue/Parsed, ANSI clean), `render.py` (header, grouping, budget, clusters), `generic.py`, `runner.py`, `core.py`, `cli.py`, `hookrewrite.py`.
- `vetgate/condense/adapters/`: `pytest_` (-q, -v, --tb=short), `dotnet` (test VSTest + build/msbuild, shared MSBuild-format parser), `jsrunners` (jest, vitest, mocha), `tsc`, `eslint` (stylish), `npmbuild` (npm/pnpm/yarn/npx wrapper: delegates to whichever adapter recognises the output).
- Adapter chosen by command words, then output sniffing. `--tool` forces one.
- Wired into `vetgate/cli.py` as `vetgate run`. Logs: per-user private dir under the OS temp dir (or `--log-dir` / `VETGATE_CONDENSE_DIR`); last 30 kept.

## Measurements (real outputs, local only)
Environment: .NET SDK 10.0.404, Node 26 (scratch tool install via npm registry; nothing of ours sent), Python 3.12.
Private monorepo: copied `PrivateApi/{src,tests}` + `PrivateAgent.Contracts` + `Scripts` into `.scratch/` (git-ignored); its tracked files untouched. juice-shop sources copied into `.scratch/js`, no deps (so tsc errors are real "missing dependency" noise).
Note: the private test run has 10393 failures only because the scratch copy lacks the repo's sibling dirs ("Could not find repo root"); it is a realistic worst case, not a code defect.

### Large real runs (not committed; raw logs only in git-ignored `.scratch`)
| run | raw tok | condensed | ratio | information check |
|---|---|---|---|---|
| dotnet test PrivateApi.Tests (30053 tests, 10393 failed) | 4,228,606 | 1,199 | ~3,500x | counts exact; 12 root causes; 12 of 10393 test names as examples, rest in log (stated). Broken scratch env: a stress test, not typical |
| pytest -v vetgate suite (849 tests, 6 failed incl. 4 injected) | 23,088 | 424 | 54x | 6/6 failing tests, messages, file:line |
| pytest -q same | 1,598 | 390 | 4.1x | 6/6 |
| dotnet build PrivateApi.Tests (ok, 73 warnings) | 13,175 | 39 | 340x | exit/ok, warning count + top codes (individual warnings not listed, by design) |
| tsc juice-shop, no deps (414 errors) | 11,952 | 705 | 17x | 8/8 error codes; per-cause counts, distinct module/property names, 3 locations per cause (rest in log) |
| eslint juice-shop (108 errors, 52 warnings) | 4,412 | 721 | 6.1x | 85/108 error locations listed, the other 23 flagged `+23 more in full log`; warnings counted by rule |

End-to-end `vetgate run` was also run live (Windows, real `.cmd` shims): `npm run build` (tsc, 8 errors), `npm test` (jest), `npm run lint` (eslint), `dotnet test` (xUnit), pytest. Exit codes passed through (2, 1, 1, 1, 1).

### Failure scenarios (committed fixtures, trimmed real outputs; `python tools/condense_measure.py`)
| scenario | raw | cond | ratio | facts kept |
|---|---|---|---|---|
| pytest -q: assertion, message, exception+stack, param, class, fixture error, captured stdout | 903 | 312 | 2.9x | 22/22 |
| pytest -v (same) | 1240 | 346 | 3.6x | 9/9 |
| pytest --tb=short | 698 | 344 | 2.0x | 8/8 |
| pytest collection error (import) | 217 | 58 | 3.7x | 4/4 |
| dotnet test xUnit: 6 failures (assert, string diff, FluentAssertions, exception w/ 3 user frames, theory) | 1091 | 229 | 4.8x | 21/21 |
| dotnet build: 4 compile errors + 2 warnings | 431 | 133 | 3.2x | 8/8 |
| dotnet test compile error | 86 | 36 | 2.4x | 2/2 |
| dotnet build ok, 11 warnings | 804 | 29 | 28x | 6/6 |
| tsc: 8 errors (dup message x4, missing module, private access) | 189 | 124 | 1.5x | 8/8 |
| eslint: 6 errors 3 warnings | 222 | 189 | 1.2x | 11/11 |
| jest: compile error suite, 6 failures, console.log | 2001 | 419 | 4.8x | 21/21 |
| vitest: load failure suite, 6 failures (ANSI) | 2377 | 411 | 5.8x | 15/15 |
| mocha: 4 failures | 340 | 227 | 1.5x | 11/11 |
| dotnet test: 57 failures (Theory x50 same exception + 7 distinct) | 21151 | 571 | 37x | 15/15 |
| npm run build (tsc through npm wrapper) | 201 | 124 | 1.6x | 7/7 |

The committed dotnet fixtures are synthetic (generated from a scratch xUnit project), no private code. Honest reading: small outputs (a few failures, terse tools like tsc/eslint/mocha) gain only 1.2x-3x; the gain is in noisy runs (verbose reporters, ANSI, passing-test spam, warnings, thousands of failures): 17x to several hundred x (the 3,500x case is a broken-environment stress test). Facts are asserted per scenario in `tests/condense_fixtures/scenarios.json` (also a test), so a lost fact fails the suite. Lost facts: none in the tables above. Known lossy-by-design: individual warnings beyond 5, per-test names beyond the budget (always counted and flagged), passing-test names, jest/vitest diff context lines.

## Claude Code hook (prototype, NOT installed)
Docs (code.claude.com/docs/en/hooks, "PreToolUse decision control"): `hookSpecificOutput.updatedInput` is supported and replaces the whole `tool_input`; permission rules are evaluated against the rewritten input; `permissionDecision` is optional (without it, auto mode may deny the changed call).
- `hooks/condense_pretool.py` -> `vetgate/condense/hookrewrite.py`; doc + settings snippet in `docs/condense-hook.md`.
- Rewrites dotnet test/build/publish/restore, pytest (incl. `python -m pytest`), jest/vitest/mocha/tsc/eslint (incl. npx), npm/pnpm/yarn/bun test|build|lint, optionally after `cd <dir> &&`. Anything with pipes, redirects, `;`, `||`, `$(...)`, backticks, extra `&&` is left alone.

## Security review fixes (applied)
1. HIGH hook: removed the `permissionDecision: allow` path entirely (`VETGATE_HOOK_ALLOW` is ignored). The hook only emits `updatedInput`; Claude Code's normal permission flow decides (docs: `permissionDecision` is optional with `updatedInput`; in auto mode an unpaired rewrite can be denied once, see docs/condense-hook.md). The `cd` prefix accepts only a plain path or a quoted path without `$`, backtick, backslash, `;`, `&`, `|`, `<`, `>`, newline; otherwise no rewrite. Tests: `cd $(evil) && ...`, backticks, `;`, `$HOME`, quoted `$(x)`, chained `&&`/`||`, watch flags, and "never emits permissionDecision". Docs recommend narrow allow rules (`vetgate run -- dotnet test*`), never `vetgate run *`.
2. MEDIUM logs: default dir `<tmp>/vetgate-runs-<uid|username>`, 0o700, refused if symlink or not owned by the user (falls back to a fresh `mkdtemp` 0o700); log files `O_CREAT|O_EXCL|O_NOFOLLOW` (where available), 0o600, random suffix. Tests: mode, O_EXCL, symlink refusal (permission bits asserted on POSIX only; Windows relies on the per-user temp ACL).
3. Review follow-ups: `.cmd`/`.bat` shims (npm, npx) run through `cmd.exe` with each argument double-quoted when it holds cmd metacharacters; args with `%`, `"` or newline are refused (exit 2) because they cannot be made safe there (tests: `a&mkdir x`, `x|echo y>f`, `%PATH%`). The log is opened first and is the child's stdout, so a run killed by an outer timeout keeps its partial log; the path is printed to stderr at start.

4. Executable lookup: `vetgate run` resolves a bare command name against PATH only and drops any hit inside the current directory (Windows `which` and CreateProcess search the cwd first), so a planted `dotnet.exe`/`npm.cmd` in the repo is never run (exit 127, "not found on PATH"). PATH entries that are relative or inside the cwd tree (`node_modules/.bin`, `bin`, `.`) are skipped; the resolved ABSOLUTE path is always what runs, also for `.cmd`/`.bat` shims (quoted for cmd.exe), and the child env gets `NoDefaultCurrentDirectoryInExePath=1`. A name with a path separator is an explicit choice and is used as given. Test: planted exe/cmd in cwd.
5. Hook vs permission rules: patterns are anchored to exact subcommands; before rewriting, the hook reads deny/ask Bash rules from user, project, local and managed settings and skips the rewrite if any rule could match the original command, or if a settings file cannot be parsed. Docs recommend exact allow rules (`Bash(vetgate run -- dotnet test)`), never `vetgate run *`. Tests: each settings location, `:*` and glob forms, bare `Bash`, broken JSON, payload `cwd`.
6. Hook settings sources (fail closed): `$CLAUDE_PROJECT_DIR`, cwd and every ancestor to the git root (settings.json + settings.local.json), user, managed (+ `managed-settings.d`); undeterminable root or any unreadable/unparseable source means no rewrite. Whitespace collapsed before rule comparison; tabs/CR/FF/VT mean no rewrite. Registry/MDM policy is not read. Hook doc marks the hook experimental; recommended delivery is the agent instruction `vetgate run -- <cmd>`.

## Housekeeping notes
- `.scratch/` was added to the shared git `info/exclude` (applies to all worktrees of this repo, harmless). It holds a copy of the private monorepo `PrivateApi/{src,tests}`, `PrivateAgent.Contracts` and `Scripts` (about 1.6 GB incl. build output) plus raw outputs; delete it when done. Nothing under the private monorepo was modified (its existing untracked files predate this work).
- Scratch tooling was installed with `npm install` under `.scratch/node` (registry download only).
- Commit trailer follows the task text (`Claude Opus 5.5`); the harness attribution reminder says `Claude Sonnet 5.5`. Flagging the mismatch.

## Limitations / not covered
- Not tested against real output: Microsoft.Testing.Platform runner (dotnet test with MTP), vite/webpack/next builds, pytest-xdist, jest with `--json`, eslint non-stylish formatters, non-English MSBuild locales. These fall back to the generic condenser (still safe, less gain).
- Merged stdout+stderr, no streaming; output is buffered until the command ends. No stdin.
- Windows validated; POSIX paths covered by unit logic, not run.
- Large logs: only the last 30 are kept in the log dir.
