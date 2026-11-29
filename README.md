# vetgate

> **Beta.** Calibrated on a private 1,200-file .NET codebase and on public repos (eShop, nopCommerce,
> Bitwarden server, Jellyfin, Ghost, cal.com, Payload, Vercel Commerce, Juice Shop). False-positive reports are very welcome.

A fast, local, low-noise security, quality and accessibility gate for code written or changed by LLM coding agents.

| Stack | Files |
|---|---|
| C# / ASP.NET Core | `.cs`, Razor `.cshtml/.razor`, `appsettings*.json`, `web.config` |
| Node.js / TypeScript | `.js .mjs .cjs .jsx .ts .mts .cts .tsx` (Express, Fastify, Koa, Next.js, NestJS, React) |
| PHP | `.php .phtml`, Blade `{!! !!}` (plain PHP, Laravel, Symfony, WordPress) |
| Markup | `.html .htm .vue .svelte` |
| SQL schema (db) | `.sql` DDL / migrations, T-SQL (SQL Server, Azure SQL) and PostgreSQL, dialect detected per file |

What it checks, in every language (same base set, see [docs/rules/baseline.md](docs/rules/baseline.md)):

- **Security:** injection (SQL, NoSQL, command, code, regex, XXE), path traversal, SSRF, open redirect, XSS,
  insecure deserialization, hardcoded secrets, weak crypto/random, disabled TLS/JWT validation, permissive CORS,
  insecure cookies, secrets in logs, stack traces returned to clients, endpoints without auth.
- **Billing:** paid APIs (Google Maps/Places/Gemini, OpenAI, Anthropic...) called in loops or render effects
  without a rate limit, cache or cap.
- **Accessibility and loaded scripts:** images without `alt`, click handlers unusable by keyboard, external
  scripts without Subresource Integrity.
- **Quality and practices:** functions over 80 lines / 15 branches, files over 500 lines, self-recursion,
  empty catch, async without error handling, debug leftovers, duplicated / unused / catch-all helpers.
- **Performance** (`--focus performance`, report-only): N+1 queries/HTTP calls in loops, linear lookups in loops,
  nested loops over the same collection, loop-invariant work, deep nesting, high cyclomatic complexity
  (C#, Node, PHP). Details: [docs/rules/performance.md](docs/rules/performance.md)

- **Deterministic and explainable.** Every finding says where the data comes from (`source`), which control is
  missing (`guard`), where it lands (`sink`) and why that is exploitable (`reason`).
- **Fast.** Milliseconds per file, no server, no model download. `--diff` scans only what changed.
- **Low noise by design.** Intra-procedural taint with guard recognition. The default vetgate is calibrated to
  0 medium+ findings on a large real-world .NET codebase (1,200+ files).
- **Built for agents.** A post-edit hook feeds findings back to the coding agent after every edit, and the
  `compact` format uses one line per finding.

It is a pre-filter, not a full SAST: data is followed within one file (including its private helpers) but not
across files, and there is no business-logic or IDOR analysis. Use it to catch the
obvious things cheaply, and keep human or LLM review for what needs reasoning.

## Install

```bash
pip install vetgate      # Python 3.10+; depends only on tree-sitter + tree-sitter-c-sharp
```

## Use

```bash
vetgate src/                                   # security focus, blocks on medium+
vetgate src/ --focus all --format text         # security + debug + quality + practices + performance
vetgate . --diff                               # only files changed vs HEAD (+ untracked)
vetgate . --diff origin/main --format sarif > gate.sarif
git diff --name-only | vetgate --files-from -
```

| Option | Meaning |
|---|---|
| `--focus security,debug,quality,practices,performance,all` | which checks to run (default `security`) |
| `--min-severity low/medium/high` | default `medium` for security only, `low` otherwise |
| `--format json/text/compact/sarif` | SARIF works with GitHub code scanning |
| `--disable RULE,...` | skip rules |
| `--include-tests` | also scan test projects (skipped by default) |
| `--include-dapper` | C#: also check dynamic Dapper SQL |
| `--no-fail` | always exit 0 |

Exit code: `0` clean, `1` findings at or above the threshold, `2` error.

Suppress one finding: `// vetgate-ignore: RULE -- reason` on the line or the line above.

## Configuration

Put a `.vetgate.toml` in the repository root (git top-level, or the scan root outside git). The CLI, the
PostToolUse hook and the pre-commit hook read it. CLI flags always override the file; `--disable` lists are
combined. Use `--config FILE` to read another file and `--no-config` to ignore it. Unknown keys print a
warning on stderr and are ignored. See [docs/vetgate.example.toml](docs/vetgate.example.toml).

```toml
focus = ["security", "quality"]
min_severity = "medium"
disable = ["DEBUG_CONSOLE_OUTPUT"]
exclude = ["legacy/**", "scripts/*.js"]   # globs relative to the repo root
include_tests = false

[thresholds]
overlong_method_lines = 80
overlong_method_branches = 15
overlong_file_lines = 500
grab_bag_max = 15

[severity]            # per-rule override
ENDPOINT_NO_AUTH = "medium"
```

## Rules (Node.js / TypeScript, HTML)

**security**: `CMD_INJ`, `CODE_INJECTION`, `SQL_INJ`, `NOSQL_INJ`, `PATH_TRAVERSAL`, `SSRF`, `OPEN_REDIRECT`,
`XSS_RAW_HTML`, `PROTOTYPE_POLLUTION`, `HARDCODED_SECRET`, `WEAK_CRYPTO`, `INSECURE_RANDOM`, `LOG_SENSITIVE_DATA`,
`CORS_PERMISSIVE`, `JWT_VALIDATION_DISABLED`, `EXCEPTION_DETAILS_IN_RESPONSE`, `CERT_VALIDATION_DISABLED`,
`INSECURE_COOKIE`, `PAID_API_UNBOUNDED` (billing), `SCRIPT_NO_SRI` (HTML/JSX/Razor)

**debug / quality / practices** (low): `DEBUG_CONSOLE_OUTPUT`, `SECURITY_BYPASS_TODO`, `EMPTY_CATCH_BLOCK`,
`SELF_RECURSION`, `SYNC_IO_IN_HANDLER`, `PROMISE_WITHOUT_CATCH`, `PROCESS_EXIT_IN_HANDLER`,
`DEPRECATED_BUFFER_CTOR`, `ASYNC_PROMISE_EXECUTOR`, `IMG_NO_ALT`, `CLICK_NO_KEYBOARD`

Details: [docs/rules/nodejs.md](docs/rules/nodejs.md)

## Rules (PHP)

**security**: `SQL_INJ`, `CMD_INJ`, `CODE_INJECTION`, `PATH_TRAVERSAL`, `SSRF`, `OPEN_REDIRECT`, `XSS_RAW_HTML`,
`INSECURE_DESERIALIZATION`, `XXE`, `HARDCODED_SECRET`, `WEAK_CRYPTO`, `INSECURE_RANDOM`, `CERT_VALIDATION_DISABLED`,
`LOG_SENSITIVE_DATA`, `EXCEPTION_DETAILS_IN_RESPONSE`, `PAID_API_UNBOUNDED`

**debug / quality** (low): `DEBUG_CONSOLE_OUTPUT`, `EMPTY_CATCH_BLOCK`, `SELF_RECURSION`, `OVERLONG_METHOD`, `OVERLONG_FILE`

Details: [docs/rules/php.md](docs/rules/php.md)

## Rules (SQL schema, `db`)

**security**: `DB_RLS_MISSING`, `DB_EXCESSIVE_GRANT`, `DB_PLAINTEXT_SENSITIVE_COLUMN`

**practices / quality**: `DB_NO_PRIMARY_KEY`, `DB_FK_NO_INDEX` (low), `DB_NULLABLE_KEY_COLUMN` (low),
`DB_REPEATED_COLUMNS` (low), `DB_LIST_IN_COLUMN` (low)

The schema is aggregated across files, so a PK, index or policy added by a later migration counts.
Details: [docs/rules/db.md](docs/rules/db.md)

## Rules (C#)

**security** (default gate): `SQL_INJ`, `CMD_INJ`, `PATH_TRAVERSAL`, `INSECURE_DESERIALIZATION`,
`HARDCODED_SECRET`, `ENDPOINT_NO_AUTH`, `WEAK_CRYPTO`, `SSRF`, `OPEN_REDIRECT`, `XSS_RAW_HTML`, `XXE`,
`CERT_VALIDATION_DISABLED`, `JWT_VALIDATION_DISABLED`, `INSECURE_RANDOM`, `CORS_PERMISSIVE`, `LDAP_INJ`,
`XPATH_INJ`, `REGEX_INJECTION`, `INSECURE_COOKIE`, `LOG_SENSITIVE_DATA`, `JWT_HTTPS_METADATA_DISABLED`,
`EXCEPTION_DETAILS_IN_RESPONSE`, `PAID_API_UNBOUNDED`; quality adds `SELF_RECURSION`
(`ENDPOINT_NO_AUTH` is reported as low: many apps expose public endpoints without `[AllowAnonymous]`.)

**debug** (low): `DEBUG_CONSOLE_OUTPUT`, `SECURITY_BYPASS_TODO`, `TEST_STUB_LEAK`
**quality** (low): `ASYNC_NO_TRY_CATCH`, `EMPTY_CATCH_BLOCK`, `OVERLONG_METHOD` (80 lines / 15 branches),
`OVERLONG_FILE` (500 lines), `SELF_RECURSION`
**practices** (low): `ASYNC_VOID`, `SYNC_OVER_ASYNC`, `THREAD_SLEEP_IN_ASYNC`, `LOG_INTERPOLATION`,
`HTTPCLIENT_PER_CALL`, `THROW_EX_RESETS_STACK`, `STRING_CONCAT_IN_LOOP`, `DISPOSABLE_NOT_DISPOSED`,
`COUNT_INSTEAD_OF_ANY`, `GC_COLLECT`, `FIRE_AND_FORGET_TASK`, `DEV_EXCEPTION_PAGE_UNGUARDED`, `SYNC_IO_IN_HANDLER`

**Razor views** (`.cshtml`, `.razor`): `XSS_RAW_HTML` for `Html.Raw` / `MarkupString`, plus `IMG_NO_ALT`,
`CLICK_NO_KEYBOARD`, `SCRIPT_NO_SRI`.
**Config files** (`appsettings*.json`, `web.config`, `app.config`): `HARDCODED_SECRET`.

Full reference (what is flagged, what is not, how to fix): [docs/rules/csharp.md](docs/rules/csharp.md)

## Baseline (only new findings)

For a repo with legacy findings, record them once and let the gate report only new ones:

```
vetgate . --focus all --write-baseline      # writes .vetgate-baseline.json at the git top-level
vetgate . --focus all                       # auto-uses the baseline; exit code counts new findings only
vetgate . --baseline other.json             # explicit file; --no-baseline ignores it
```

Fingerprints use the relative path, rule, the finding line with whitespace removed and an occurrence index, so
they survive line shifts. The file stores only sha256 hashes, never code. The PostToolUse and pre-commit hooks
also respect the baseline.

## Repo-level helper checks

A full scan with `--focus quality` (any language) also looks across files: `DUPLICATE_HELPER` (copy-pasted
function bodies), `UNUSED_HELPER` (helpers nothing calls), `HELPER_GRAB_BAG` (utils/helpers files with more
than 15 functions) and `REINVENTED_STDLIB` (hand-written `deepClone`, `IsNullOrEmpty`...). They are low and
never run in the hooks or with `--diff`. Every language implements the same base set:
[docs/rules/baseline.md](docs/rules/baseline.md).

## Example

```
$ vetgate Controllers/ToolsController.cs --format text
Controllers/ToolsController.cs:19: [HIGH] CMD_INJ (deterministic, 1.0)
    source: request parameter 'tool' ([FromQuery])
    guard : no allowlist / argument escaping before process start
    sink  : process execution (executable: tool)
    reason: Request-controlled text becomes part of the executable or its command line; ...
```

## GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: stuckerbsas/vetgate@v0
```

On pull requests only changed files are scanned. Findings go to code scanning as SARIF, and the job fails on
medium+ unless `fail: false`. Inputs and a full workflow: [docs/github-action.md](docs/github-action.md).

## Coding-agent integration

- **Post-edit hook (Claude Code):** the `vetgate-hook` command runs as a `PostToolUse` hook on `Edit|Write`.
  It reports medium+ findings anywhere in the edited file and low findings only on lines changed vs git `HEAD`,
  so legacy noise does not flood the context. It says nothing when the file is clean and never blocks the edit.
  ```json
  { "hooks": { "PostToolUse": [ { "matcher": "Edit|Write|MultiEdit", "hooks": [
      { "type": "command", "command": "vetgate-hook", "timeout": 30 } ] } ] } }
  ```
- **git pre-commit hook:** `hooks/pre_commit.py` checks the staged files, blocks the commit on medium+ findings
  and lists low ones without blocking (skip once with `git commit --no-verify`). Add to `.git/hooks/pre-commit`:
  ```sh
  python /path/to/vetgate/hooks/pre_commit.py || exit 1
  ```
- **Skill:** [SKILL.md](SKILL.md) tells an agent when to run the vetgate and how to act on the results.

## Feedback and data

- **Report a false positive or a missed issue:** `vetgate report Path/File.cs:42` (add `--kind missed-issue`,
  `--open` to open the browser). It prints the prefilled issue so you can review or trim the snippet; nothing is
  sent automatically.
- **Local case log:** the post-edit hook appends each finding it reports to `~/.vetgate/findings.jsonl` (local
  only; `VETGATE_NO_LOG=1` disables it, `VETGATE_HOME` moves it). `vetgate feedback` labels cases as *fixed*
  (likely true positive) or *suppressed* (likely false positive), and `vetgate feedback --export cases.jsonl`
  writes them as a dataset for training a learned second layer.

## Development

```bash
python -m unittest discover -s tests       # fixtures + core tests
python run_fixtures.py                     # fixtures + false-positive check on real codebases
```

Each rule has a fixture in `fixtures/<lang>/` with a `FIXTURE-RULES: ...` header and an `EXPECT: RULE` marker on
every line that must be flagged. Vulnerable and safe cases sit side by side, and the reported set must match
exactly. Real-codebase false-positive targets come from `--fp-target`, `$VETGATE_FP_TARGETS` or a gitignored
`vetgate.local.json` (`{"fp_targets": ["..."]}`). They must give 0 medium+ findings.

New rule: fixture first, then the rule, then `run_fixtures.py` must be all green.

New language: add `vetgate/languages/<lang>/` exposing `NAME`, `EXTENSIONS`, `FOCUSES`, `is_test_file`,
`analyze(path, source, focuses, options)` and register it in `vetgate/languages/__init__.py`.

```
vetvetgate/cli.py, core.py      CLI, finding schema, suppressions, diff mode, json/text/compact/sarif
vetvetgate/languages/csharp/    common (parser + taint), security, security_web, debug, quality, practices
fixtures/                    regression fixtures per language
hooks/post_edit_gate.py      Claude Code post-edit hook
```
