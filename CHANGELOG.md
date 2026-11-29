# Changelog

## 0.7.0
- DB pack (`.sql`, PostgreSQL + T-SQL): RLS missing on tenant tables (medium, blocks), excessive grants,
  plaintext secret columns, missing primary key, FK without index, nullable key columns, repeated / list columns.
  Schema is built across all migrations, so a later ALTER counts; `.sql` files inside `Migrations/` are scanned.
- New `performance` focus (C#, Node, PHP, all low): DEEP_NESTING, HIGH_COMPLEXITY, NESTED_LOOP_SAME_COLLECTION,
  QUERY_IN_LOOP, LOOP_INVARIANT_WORK, LINEAR_LOOKUP_IN_LOOP. Thresholds `max_nesting_depth` /
  `max_cyclomatic_complexity` in `.vetgate.toml`. `--focus all` includes it.

## 0.6.0
- GitHub Action (`action.yml`): scans PR diffs, uploads SARIF to code scanning, fails on medium+.
- Baseline mode: record existing findings and only gate on new ones (all languages).
- `.vetgate.toml` config: thresholds, severity overrides, disabled rules.
- PHP language pack: baseline security, debug and quality rules, incl. NOSQL_INJ, JWT_VALIDATION_DISABLED,
  CORS_PERMISSIVE, INSECURE_COOKIE, ENDPOINT_NO_AUTH, SECURITY_BYPASS_TODO, TEST_STUB_LEAK.
- `docs/rules/baseline.md`: checklist every language pack follows.

## 0.5.4
- Same as 0.5.3 (not published: PyPI rejected an invalid classifier).

## 0.5.3
- Docs: README / PyPI page describe all languages, the baseline rule set, repo-level helper checks and
  the pre-commit hook.

## 0.5.2
- Fix: ignored folders are matched relative to the scanned directory, so a repo that lives under a
  `worktrees` folder is still scanned; edited / staged files are never dropped for being in `.claude`.

## 0.5.1
- `hooks/pre_commit.py`: git pre-commit hook on staged files (blocks on medium+, lists low).
- Scans skip `.claude`, `.worktrees` and `worktrees` (agent worktrees are full repo copies).

## 0.5.0
- Repo-level helper checks on full scans with `--focus quality` (C# and Node.js): `DUPLICATE_HELPER`,
  `HELPER_GRAB_BAG`, `UNUSED_HELPER`, `REINVENTED_STDLIB`. Not run by the post-edit hook or with --diff.
- `OVERLONG_METHOD` now fires at 80 lines or 15 branch points (was 120 / 25); new `OVERLONG_FILE` (> 500 lines),
  both quality / low.
- Baseline parity (docs/rules/baseline.md): every language implements the same core rules.
- Node.js: `INSECURE_DESERIALIZATION`, `XXE`, `REGEX_INJECTION`, `ENDPOINT_NO_AUTH` (low), `TEST_STUB_LEAK`,
  `ASYNC_NO_TRY_CATCH`, `OVERLONG_METHOD`.
- C#: `CODE_INJECTION` (CSharpScript), `NOSQL_INJ` (MongoDB filters from request text), `SYNC_IO_IN_HANDLER`.
- C#: `PAID_API_UNBOUNDED` (paid API calls in loops / LINQ `Select`, no rate limit, cache or cap) and
  `SELF_RECURSION`. Razor views already get `IMG_NO_ALT`, `CLICK_NO_KEYBOARD` and `SCRIPT_NO_SRI`.

## 0.4.0
- Node.js / TypeScript pack (`.js .mjs .cjs .jsx .ts .mts .cts .tsx`): 18 security rules with request-data
  taint (Express, Fastify, Koa, Next.js, NestJS) plus debug / quality / practices rules. See docs/rules/nodejs.md.
- `PAID_API_UNBOUNDED` (medium): paid API calls (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) inside
  loops, `.map/.forEach`, `setInterval` or `useEffect` without deps, in files with no rate limit / cache / cap.
- `SELF_RECURSION` (quality, low): functions that call themselves.
- HTML / Vue / Svelte pack, plus markup checks in JSX/TSX and Razor: `IMG_NO_ALT`, `CLICK_NO_KEYBOARD`
  (practices, low) and `SCRIPT_NO_SRI` (external script/stylesheet without `integrity=`; medium over http).

## 0.3.3
- Case-log snippets drop whole PEM key blocks and unquoted high-entropy lines (fail closed).
- CLAUDE.md project guide for coding agents.

## 0.3.2
- Security hardening of the local case log: the hook prints findings before logging and logging can never
  break it; no code snippet is stored for secret-related rules or config files; snippets are redacted
  (tokens, keys, passwords, JWTs); the log file is owner-only where supported; corrupt log lines are skipped.

## 0.3.1
- `SQL_INJ` follows SQL text across same-file helpers: built in one method (or returned by a helper) and
  executed raw in another.
- Feedback loop: the post-edit hook keeps a local log (`~/.vetgate/findings.jsonl`, disable with
  `VETGATE_NO_LOG=1`). `vetgate feedback` labels each case as fixed (likely true positive) or suppressed
  (likely false positive); `--export cases.jsonl` writes a local training dataset.
- `vetgate report FILE:LINE` prepares a GitHub issue (false positive / missed issue) for you to review;
  nothing is sent automatically. Issue templates added.

## 0.3.0
- Same-file helper flow: request data is followed into private/static helpers of the same file (sinks inside
  the helper are reported) and back out of helpers that return it. Still no cross-file analysis.
- New `razor` pack (`.cshtml`, `.razor`): `XSS_RAW_HTML` for `Html.Raw` / `MarkupString`; high when the value
  comes from the request, low (review) for model/view data. Localization, JSON-encoded and sanitized values
  are ignored.
- New `dotnetconfig` pack (`appsettings*.json`, `web.config`, `app.config`): `HARDCODED_SECRET` for
  connection-string passwords, storage/service-bus account keys, provider tokens and sensitive keys.
  Placeholders, `${ENV}`, Key Vault references and empty values are ignored; `*.Development.json` and local
  databases are low.
- `vetgate-ignore` also works in Razor (`@* ... *@`) and XML (`<!-- ... -->`) comments.

## 0.2.0
- C# security: `LDAP_INJ`, `XPATH_INJ`, `REGEX_INJECTION`, `INSECURE_COOKIE`, `LOG_SENSITIVE_DATA`,
  `JWT_HTTPS_METADATA_DISABLED`, `EXCEPTION_DETAILS_IN_RESPONSE` (22 security rules total).
  The exception rule follows the catch variable under any name and locals copied from it; returning the
  stack trace / whole exception is medium, `.Message` only is low.
- C# practices: `STRING_CONCAT_IN_LOOP`, `DISPOSABLE_NOT_DISPOSED`, `COUNT_INSTEAD_OF_ANY`, `GC_COLLECT`,
  `FIRE_AND_FORGET_TASK`, `DEV_EXCEPTION_PAGE_UNGUARDED`.
- Calibrated against eShop, nopCommerce, Bitwarden server and Jellyfin.

## 0.1.0
- First public beta: C# security/debug/quality/practices focuses, diff mode, SARIF/compact output,
  inline suppressions, `vetgate-hook` for Claude Code.
