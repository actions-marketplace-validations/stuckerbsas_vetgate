# PG-REPORT: SQL injection (CWE-89) against PostgreSQL, C# and Node.js/TypeScript

Branch `pg` (from main c6ec1b4). Practice set: `wt-vetgate-pg-practice` (60 cases). Own set: `wt-vetgate-pg-practice-own`
(4 C# manifests with 47 cases + 1 JS manifest with 13 cases, written to generalize the shapes).

## 1. Practice set, baseline vs final (findings medium+, case folder + CWE)

| Language | Tier | Vulnerable | Detected base | Detected final | Safe | False alarms base | False alarms final |
|---|---|---|---|---|---|---|---|
| csharp | T1 | 5 | 5 | 5 | 2 | 0 | 0 |
| csharp | T2 | 5 | 2 | 5 | 2 | 0 | 0 |
| csharp | T3 | 5 | 1 | 5 | 2 | 0 | 0 |
| csharp | T4 | 5 | 3 | 5 | 4 | 0 | 0 |
| javascript | T1 | 5 | 3 | 5 | 2 | 0 | 0 |
| javascript | T2 | 5 | 3 | 5 | 3 | 1 | 0 |
| javascript | T3 | 5 | 4 | 5 | 2 | 0 | 0 |
| javascript | T4 | 5 | 1 | 5 | 3 | 0 | 0 |
| **Total** | | 40 | 22 (55%) | 40 (100%) | 20 | 1 (5%) | 0 (0%) |

Per language: C# 11/20 -> 20/20, JS 11/20 -> 20/20. The practice set was used to find gaps; the fixes are written as library
and data-flow models (see section 6), then checked on the own sets below, which the fixes were not tuned on.

Low-level (note, below the default gate) findings on safe cases: C# 3 -> 6 of 10 safe cases carry a note-level "built only from
constants/locals" smell (pgp-cs-026, 027, 030 became visible because the new sinks now reach the existing low-severity path);
JS 4 -> 4 (pgp-js-023 cleared, pgp-js-028 added). None reaches medium. This is the same class of low finding the engine already gave for
`ExecuteSqlRaw`/`NpgsqlCommand(..)` with validated parts.

## 2. Own practice sets (not tuned to; base vs final)

| Set | Content | Base | Final |
|---|---|---|---|
| own C# 1 (cs-001..019) | 10 vuln / 9 safe | 4/10, 0 FA | 10/10, 0 FA |
| own C# 2 (cs-020..034) | 8 vuln / 7 safe (target-typed new, raw strings, IN lists, CopyStatement helper, claims, allowlists, QuoteIdentifier) | 1/8, 0 FA | 8/8, 0 FA |
| own C# 3 (cs-035..040) | DTO allowlist, id claim, Dapper params, EF placeholders, getters, 3-file wrapper | 0/1, 0 FA | 1/1, 0 FA |
| own C# 4 (cs-041..047) | `+=` fragments, batch initializer, builder helper, minimal API | 1/5, 0 FA | 5/5, 0 FA |
| own JS (js-001..013) | knex, sequelize, TypeORM, kysely, prisma, pg-format, postgres, middleware | 8/9, 1 FA | 9/9, 0 FA |

## 3. False alarms

- Default gate (medium+): 0 on the 20 practice safe cases, 0 on all own safe cases (23 C#, 4 JS).
- Public benchmark: unchanged (section 5). Calibration repos: no new medium or high finding (section 7).
- Note-level only: listed in section 1.

## 4. Tests

- Full suite on the final tree: `pytest -q` 842 passed, 881 subtests (base collects 840 tests; the +2 are the new
  `tests/test_pg_prefilters.py`, no test removed).
- New fixtures: `fixtures/csharp/pg_npgsql_test_fixture.cs` (13 expected findings plus safe twins: batch ctor, CreateCommand, COPY, SET via
  Dapper + claim, search_path getter, DTO method, StringBuilder-backed builder, target-typed `new`, batch initializer, `+=`,
  `User.Claims`, hand-built IN list, raw-string literal);
  `fixtures/csharp_xfile/v32_pg_sql_text_wrapper`, `v33_pg_items_getter_schema`, `s26_pg_sql_text_wrapper_constant_callers`,
  `s27_pg_dto_numeric_members`; `fixtures/nodejs/pg_sql_fixture.ts`; `fixtures/nodejs_xfile/v56`, `v57`, `s56`.
- `tests/test_pg_prefilters.py`: pre-filters keep lone Postgres sinks (Node: findings equal with and without pre-filters; C#: sink
  hints cover batch-command and ExecuteScalar-only spellings). One real hole found and closed by it: a file whose only sink
  spelling was `NpgsqlBatchCommand c = new("..." + x)` / `new("..")` in a batch initializer was skipped by the C# hint list.

## 5. Public benchmark (default manifest, `--run-vetgate`)

- Base c6ec1b4 and branch: detection 73% (349/476), false alarms 2% (6/366) on both; per-case outcome identical for 842 cases.
- Merged SARIF diffed as (file, line, rule, level) sets: 821 vs 821 findings, 0 new, 0 lost (covers non-SQL rules too, which matters
  because the Node `callee()` change and the C# member-safety check touch every rule).

## 6. What changed (generic models, no case/file/function names)

C# (`languages/csharp/security.py`, `common.py`, `xfile.py`):
- Sinks: `NpgsqlBatchCommand` ctor, target-typed `new(...)` (typed by its declaration; untyped batch initializer entries when the text reads as SQL),
  `DbDataSource/NpgsqlConnection.CreateCommand(sql)`, COPY entry points (`BeginText/Binary/RawBinary Import/Export[Async]`).
- SQL text recognition adds PostgreSQL statements (`SET`, `COPY`, `CALL`, DDL, `NOTIFY`, ...) when a string piece starts with the keyword.
- `sql += $" AND x = '{v}'"` fragments appended to a local that reaches the sink.
- Numeric / bool / Guid / enum members of DTOs declared in another project file are not taint (`paging.PageSize`); needs every
  declaration the project index returns for that type name to say so.
- Thin wrappers: a method whose SQL-text parameter reaches the command is a cross-file sink (marker mode only, so a bare
  `Run(string sql)` is not reported on its own). Callers decide through the existing cross-file engine.
- SQL-flow-only taint (flag on the SQL analyzer instance, other rules untouched): getters with a body, `builder.Sql` reads from a
  same-file StringBuilder-backed class whose fields receive request data, methods of request-bound model classes (their text
  members are the request), identity claims (`User.FindFirst(x)`, `User.Claims`) except identity-issued ids.
- `ctx?.Items[...]` (conditional access) is now recognised as HttpContext.Items.

Node (`languages/nodejs/*`, see the JS fork notes in the commit): `await pool.query<T>()` call shape, pg-format `%I/%L/%s`,
drizzle/kysely `sql.raw/sql.lit`, TypeORM builder variables, pg-copy-streams, PostgreSQL statements for statement methods,
rest parameters, nested middleware fields, same-file middleware, `@/` root alias. Statement-only SQL (no DML keyword) with no request
data is not reported even at note level (migrations and session setup template their own prefixes).

## 7. Speed and calibration (`vetgate --min-severity low --no-config --no-baseline`, 20-core machine)

Order base, new, new, base for the four smaller repos (min of two runs per side, seconds; the first pass of any side is cold):

| Repo | Base | Branch | Ratio |
|---|---|---|---|
| eShop | 5.5 | 6.6 | 1.2 (1 s) |
| jellyfin | 91.0 | 89.6 | 0.98 |
| cal.com | 141.5 | 136.7 | 0.97 |
| strapi | 133.6 | 135.2 | 1.01 |
| n8n (single run each, both sides at the same time) | 1348.5 | 1348.4 | 1.00 |
| **Total** | 1720.1 | 1716.5 | **1.00** (limit 1.30) |

Findings diff (sorted, same severity filter), base vs branch:
- eShop 19 = 19, jellyfin 20 = 20, cal.com 222 = 222: identical, both orders.
- strapi: first branch build had 3 new note-level findings (`SAVEPOINT ${uuid-local}`, `SET search_path TO "${config schema}"`,
  `CREATE DATABASE ${name}` in test infra): all false (no request data). After requiring request data for statement-only SQL: 0 diff.
- n8n: first branch build had 183 new note-level findings, all `SQL_INJ` L: 169 DDL in `migrations/{postgresdb,sqlite}` templated with the
  migration context `tablePrefix` (false), 14 in repositories / query runners (`SAVEPOINT`, savepoint ids, `this.tableName`, helper-built
  clauses; internal values, not exploitable; consequence of recognising `await runner.query<T>(...)`). Statement-only ones were
  removed by the same gate; the final diff is listed in section 8.

## 8. n8n final diff

Final branch build vs base on n8n (`--min-severity low`): 736 -> 744 findings, 0 lost, 8 new, all note-level `SQL_INJ` (no new medium/high).
Verdict for each: false (not exploitable), consequence of now recognising `await runner.query<T>(...)` / `connection.execute<T>(...)`
as a SQL sink, then reporting the existing "built only from constants/locals" smell.

| File:line | Verdict | Why |
|---|---|---|
| db/repositories/agent-execution-statistics.repository.ts:65 | false | `claimBatch` and stats expressions are internal constants |
| db/repositories/scheduled-task.repository.ts:879, 974, 1003 | false | `this.tableName` and SQL helper methods of the same class |
| db/repositories/workflow-statistics.repository.ts:223 | false | internal constants |
| nodes-langchain/.../EmbeddingsOracleDB/listModels.ts:25 | false | ternary of two string literals; the filter goes through a bind (`:modelNameFilter`) |
| cli/modules/token-exchange/.../token-exchange-jti.repository.ts:49, 98 | false | table name plus identifiers quoted by the driver's `esc()` |

Strapi final: 0 diff; eShop, jellyfin, cal.com: 0 diff. Timing of this last n8n run (940 s alone) is not comparable to the paired run above.

## 9. Known weak points

- `ID_CLAIM_RE` is a name-based exemption (`NameIdentifier`, `sub`, `oid`, `tid`, `jti`, `uid`, `userid`, `id`): an exempt claim falls back to the old low
  finding, not silence. Other claims count as untrusted text for SQL only (tenant slug, display name, schema).
- PostgreSQL statement keywords are an enumerated list: `$"CLUSTER {t}"` or `$"{verb} TABLE {t}"` is not recognised as SQL text unless a DML keyword is present.
- Variable-name heuristics that already existed still apply (`quoted`, `escaped`, `sanitized`, `bracketed` parts count as safe by name).
- The request-bound model seed (C#) only covers models whose binding endpoint is in the same file; a DTO bound in another file
  and building SQL in its own method is only found when the SQL text itself reaches a sink there with a request-derived parameter.
- Builder tracking is "fields that receive request data" per class, not per instance: two builders of one class, one fed with request data and one
  with constants, are not told apart.
- Node: same-file middleware that stores request data is only seen when the file imports something from the project; pg-format with a
  non-literal format string or `withArray` keeps the generic reading; `sql.lit` only when its argument is tainted.
- Low-level (note) findings: the new sinks feed the existing "built only from constants/locals" path, so more note-level smells appear on
  safe code (still 0 at the default medium gate).
- Cross-file engine budget is wall-clock based, so very large repos can resolve slightly differently under heavy machine load
  (observed: identical across 4 runs on idle machine).
