# Agent shortcuts (C#, Node.js / TypeScript, PHP)

Rules for the shortcuts coding agents take to get a green run: an access check stubbed to `true`, a catch-all that
hides the failure, a placeholder that ships, a silenced checker, a skipped test. One shared engine,
`vetgate/agentic.py`. It works on the tree-sitter tree of each pack, with comments and string contents masked, so
text inside strings and comments never matches.

| Rule | Severity | Focus | Flags |
|------|----------|-------|-------|
| `AUTH_BYPASS_PATTERN` | high | security | an access-check function that takes input but whose whole body is `return true` (`verifyToken(t) { return true; }`, `canActivate(ctx) => true`, `ValidateToken(string t) { return true; }`, `can_edit($u, $p) { return true; }`). Skipped in classes named AllowAll / Fake / Mock / Stub / Noop / Test. |
| `AUTH_BYPASS_PATTERN` | medium | security | auth code that lets the request through behind a dev-environment test (`NODE_ENV`, `IsDevelopment()`, `app()->isLocal()`, `APP_ENV`) or a skip switch (`SKIP_AUTH`, `DISABLE_AUTH`, `disable_authentication`), when the branch only calls `next()` / returns `true` |
| `BROAD_CATCH_SILENT_RETURN` | medium | security | a catch-all inside an access check that returns `true` / `next()`: the check fails open |
| `BROAD_CATCH_SILENT_RETURN` | low | practices | a catch-all (`catch`, `catch (Exception)`, JS `catch (e)`, PHP `\Throwable` / `\Exception`) whose only statement returns a constant (`null`, `false`, `[]`, `default`, `new List<T>()`). An explaining comment inside the block is enough to skip it. |
| `NOT_IMPLEMENTED_STUB` | low | quality | `throw new NotImplementedException()`, `throw new Error("Not implemented")`, an empty function whose only content is a TODO comment |
| `GATE_BYPASS` | low* | practices | a bare `@ts-ignore` / `@ts-nocheck` (one with a reason after it, `@ts-ignore -- legacy typings`, is accepted), a bare `eslint-disable`, a bare `#pragma warning disable`, `@phpstan-ignore*`, `@psalm-suppress all`, a bare `phpcs:disable`, `NOSONAR`, a bare `nosemgrep`, a `vetgate-ignore` without a written reason, and `--no-verify` / `HUSKY=0` in code and in shell scripts (`*.sh`). Also `continue-on-error: true` in GitHub Actions (docs/rules/actions.md). |
| `TEST_WEAKENED` | low* | practices | test files only: `it.skip` / `.only` / `xit` / `fit`, `[Fact(Skip = ...)]`, `[Ignore]`, `Assert.Inconclusive`, `markTestSkipped`, always-true assertions (`expect(true).toBe(true)`, `Assert.True(true)`, `$this->assertTrue(true)`), empty test bodies |
| `LLM_OUTPUT_TO_SINK` | medium / low | security | files that import an LLM SDK only. In one function, text from an LLM call (OpenAI, Anthropic, Gemini, Vercel AI SDK `generateText`, LangChain `invoke`, Semantic Kernel, Microsoft.Extensions.AI, openai-php) becomes the code / command / SQL text itself (medium) or raw HTML (`innerHTML`, `Html.Raw`, `HtmlString`: low). Bound parameters, argument lists, sanitizers and schema parsing do not count. Kept below high until calibrated on repositories that use LLM SDKs heavily. Engine: `vetgate/llm.py`. |
| `IMPORT_NOT_DECLARED` | low* | practices | Node / TypeScript: a bare package import / require that no package.json up to the repository root declares, and that is not declared by a workspace package either. Built-ins, tsconfig `paths` / `baseUrl` aliases and `#imports` are skipped. Typical of a hallucinated package. |
| `MIGRATION_DESTRUCTIVE` | low* | practices | SQL migrations (db pack): `DROP TABLE`, `DROP COLUMN`, `DROP SCHEMA/DATABASE`, `TRUNCATE`, `DELETE` without `WHERE`, column type change. A `DROP TABLE IF EXISTS t` followed by `CREATE TABLE t` (a re-create script) is skipped. The hook now also checks `.sql` files under `Migrations/`. |

\* Escalated in the post-edit hook. When the agent adds one of these on a line it just changed, the hook shows it
once as a `W` group with its cause and fix, under a `WARN` header. It does not block, and it is not repeated. In
the CLI and in the pre-commit gate they stay ordinary low findings.

## Related hook and CLI features

- **Loop line.** When a rule stays blocking for 3 consecutive edits of the same file with no fewer findings than
  before, the hook adds `loop: still failing after repeated edits: RULE (n edits). Stop re-patching: ...` (again at
  6, 9...).
- **`--strict-ignores`** (or `strict_ignores = true` in `.vetgate.toml`). A `vetgate-ignore` without a written
  reason suppresses nothing and is reported as `IGNORE_WITHOUT_REASON` (medium). Reason grammar:
  `vetgate-ignore: RULE -- reason`, `vetgate-ignore: RULE (reason)`, or plain words after the rule list.
- **`vetgate stats`** summarises the local findings log (`~/.vetgate/findings.jsonl`): counts per severity and
  outcome, the fix rate of blocking findings, and the top rules. It shows no paths and sends nothing; `--json` gives
  machine-readable output. The hook labels a logged finding `fixed` when it disappears from the file it just
  scanned, and `suppressed` when a vetgate-ignore now covers it.

## Calibration (2026-11)

Scanned with every focus, test files included: 13 repositories with about 30k files (3 private, eShop,
nopCommerce, Sylius, WooCommerce, documenso, juice-shop, DVWA and others).

- **Private targets:** 0 medium+.
- **Medium+ elsewhere:**
  - DVWA's `disable_authentication` switch: a true positive.
  - nopCommerce `FilePermissionHelper`, a catch-all that grants the file permission check: fails open, kept.
- **WooCommerce `is_extension_allowed`:** a stub returning true. This led to dropping `allowed`, `owner`, `scope`
  and `policy` from the auth words.
- **Lows:** sampled by hand, and they read as the intended smell (skipped e2e tests, `@phpstan-ignore-next-line`,
  catch-all returning `null`).
