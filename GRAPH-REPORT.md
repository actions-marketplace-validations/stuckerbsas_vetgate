# vetgate code graph - prototype report (branch `graph`)

Goal: an AI agent (any model) locates code without reading whole files. Output is for a model: compact, stable, no prose.
Measured on this machine (Windows, Python 3.12, warm file cache, nothing else running unless noted).

## 1. Design

Language-neutral core; each language plugs in through an adapter.

| layer | module (`vetgate/graph/`) | knows about languages? |
|---|---|---|
| adapter registry | `adapters.py` | data only: grammar + `lang/*.scm` + optional resolver hook + test-command template |
| extraction | `extract.py` | no. Runs the adapter's tree-sitter query, reads captures by a fixed naming contract |
| storage + incremental update | `store.py` | no |
| resolution | `resolve.py` | no (name/type/import/inheritance rules; imports resolved by the adapter hook) |
| queries | `query.py` | no |
| output | `fmt.py` | no |
| test layer | `tests.py` (own table `test_links`) | no |
| CLI | `cli.py` (`vetgate graph ...`) | no |

No second parser: the registry points at vetgate's own `CS_LANGUAGE/cs_parser`, `nodejs.common.PARSERS` and `php.common.parser`. JS import resolution reuses `nodejs.xfile.resolve_specifier` (tsconfig aliases).

Capture contract of a `.scm` file: `@def.<kind>` (+`@name`,`@params`), `@call` (+`@name`,`@recv`), `@import` (+`@spec`,`@imported`,`@local`), `@extends`, `@inject`/`@field`/`@typed` (+`@name`,`@type`), `@route`/`@route.before` (+`@method`,`@path`,`@handler`), `@prefix`/`@group`, `@test`. Documented at the top of `adapters.py`.

### Adding a language = a query file
- Proof: **PHP** = `lang/php.scm` with **17 lines** + **1 registry row** (4 lines of data, no logic). Built on BookStack (2,200 files, 3.3 s): classes, methods, calls with typed-promotion receivers, `use` imports and `Route::get('/x',[C::class,'m'])` routes resolve.
- Existing: C# 28 lines; JS+TS 33 lines (`ecma.scm` 18 shared, `javascript.scm` 3, `typescript.scm` 12). No Python per language except the registry row (JS also names its resolver hook).
- Fallback: an adapter without a `.scm` (or with a missing file) gets a generic outline (top-level definitions by common node types that have a `name` field). A grammar that fails to import is skipped, never a crash (test `test_fallback_outline_through_graph`).
- Language-specific bits still in the core (honest list): `resolve.py` keeps a keyword set for "self" receivers (`this/self/$this/base/super`) and a stop-list of very common method names that blocks the unique-name heuristic.

### Schema (SQLite, one file per project: `.vetgate/graph.db`, or `--db`)
`files`, `names(id, name)` (every repeated string stored once), `symbols(file, kind, name, parent, start, end, sig-tail, is_test, route_*)`, `refs(file, src, kind[call|extends|inject|handler], name_id, recv_id, line, dst, conf)`, `imports`/`typed` (ids into `names`), `reexp` (barrel re-exports, `export default`), `xnames(name_id, file_id)` (names of unresolvable calls, see 8), `test_links` (coverage links only).
`conf`: `r` resolved, `h` heuristic (unique name project-wide, `~`), `a` ambiguous (name exists several times, `?`). Query-time evidence: `i` through an interface with one implementation (`^`), `m` through an interface with several (`^?`). External / unresolvable calls are not stored per call site (section 8).
Edges: imports, calls (cross-file), extends/implements, constructor injection, HTTP route to handler (ASP.NET attributes + minimal APIs incl. `MapGroup`, Express, NestJS decorators, Laravel array syntax).

### Incremental update
Per file, keyed by path + mtime + size + sha1. Same mtime+size: skipped. Changed mtime, same hash: row touched, no parse. Changed: old rows dropped, file re-parsed, then only the refs that can be affected are re-resolved: refs of the changed file, refs whose target was in it, and refs elsewhere whose name equals a symbol added or removed. Deleted files are removed. A rename (same hash, new path) moves the row and keeps symbols and the test layer.

## 2. Output format (chosen by measurement)

One line per item. `F<n>` ids for files (each path printed once in a legend). `s-e kind Qualified.name(params)`, `@line` call sites, `<-` callers, `=>` handler, `->` callees, `~` heuristic, `?` ambiguous. Tokens = chars/4. `--max-tokens` (default 800) is a hard cap on the whole answer (legend, marker, footer included). Truncation marker: `+N more (--max-tokens 1600 or narrow the query)`. `--format json` keeps the same budget.

Example (`route /rest/user/login`, juice-shop):
```
F1=server.ts
F2=routes/login.ts
F3=lib/insecurity.ts
@F1
633-633 route POST /rest/user/login => F2:login -> F2:verifyPreLoginChallenges,F3:hash,?then,F4:queryResultToJson,F3:authorize,+3
```
Three layouts on the same 40 questions (tokens for all plans; all find the same 39 answers):
- A: full path on every line and reference: **8,418**
- B: file legend + `F1:s-e ...` on every line: **7,563**
- C: legend, lines grouped under `@F1` without prefix, same-file references unprefixed: **7,492** (default, `--style a|b|c`)
C saves 11% against A; against B the gain is small (1%) but free.

## 3. Build and update measurements

Fresh DB, `vetgate graph build`, warm cache:

| repo | files | build | DB | symbols | refs r / h / a / x |
|---|---|---|---|---|---|
| eShop (C#) | 554 | 0.9 s | 1.5 MB | 1,841 | 1,024 / 187 / 483 / 4,275 |
| juice-shop (JS/TS) | 680 | 1.9 s | 5.4 MB | 4,491 | 2,237 / 1,320 / 3,262 / 22,366 |
| cal.com (TS) | 5,028 | 13.5 s | 26.7 MB | 17,244 | 14,581 / 8,532 / 13,986 / 57,855 |
| OrchardCore (C#) | 7,377 | 21.7 s | 45.8 MB | 33,217 | 38,084 / 10,543 / 25,687 / 55,101 |
| BookStack (PHP, query-only adapter) | 2,200 | 3.3 s | 8.4 MB | 8,802 | 9,552 / 5,027 / 9,748 / 21,984 |

An earlier OrchardCore build took 178 s while pytest and other builds ran in parallel: timings need a quiet machine. `wwwroot`, `node_modules`, `bin`, `obj`, `vendor`, `dist` are skipped. About half of the DB is external-call refs (kept so a symbol added later resolves them).

Incremental update. Calib files are not edited: the DB row's hash/mtime is invalidated so the file counts as changed. wall = whole CLI process including Python start; in = the update itself.

| repo | `update <root> <file>` wall / in | full `update`, one file changed, wall / in | full `update`, nothing changed, wall / in | refs re-resolved |
|---|---|---|---|---|
| eShop | 0.26 / 0.10 s | 0.27 / 0.12 s | 0.18 / 0.05 s | 61 |
| juice-shop | 0.22 / 0.08 | 0.28 / 0.11 | 0.20 / 0.05 | 91 |
| cal.com | 0.33 / 0.15 | 0.60 / 0.43 | 0.50 / 0.31 | 512 |
| OrchardCore | 0.66 / 0.46 | 1.01 / 0.80 | 0.53 / 0.35 | 1,611 |
| BookStack | 0.28 / 0.12 | 0.43 / 0.19 | 0.26 / 0.10 | 799 |

## 4. Graph vs naive: 40 questions (10 per repo)

Questions, expected file+symbol and the graph plan were written from the source before any graph query (`tools/graph_bench.py`; rerun with `python tools/graph_bench.py <calib> <db-dir>`). Mix: definition lookups, concept guesses ("where is the order total computed"), callers/callees, routes, outlines, show, tests.
- Naive = text search (capped at 250 lines, like a grep tool) + whole files read in order (source before tests/frontend, most matches first, max 8 files), every token counted. Outline questions: naive reads the named file. show/outline/what-does/tests questions need a file read; definition questions can be answered from a search line.
- Graph = the plan's calls at the default 800 budget, command text included. Found = expected path and symbol appear in the output.

| repo | naive tokens | graph tokens | answer reachable: naive / graph (of 10) |
|---|---|---|---|
| eShop | 42,154 | 1,399 | 8 / 10 |
| juice-shop | 77,270 | 1,130 | 8 / 10 |
| cal.com | 59,331 | 2,319 | 8 / 9 |
| OrchardCore | 287,750 | 2,644 | 9 / 10 |
| **total** | **466,505** | **7,492** | **33 / 39 (of 40)** |

Median per question: naive 4,065 tokens, graph 86 (median ratio 17x; the graph was never more expensive; best 1,900x, worst 1.2x). Totals are dominated by a few huge naive cases (OrchardCore `api/tenants` 114k, `api/queries` 75k).
- Naive missed: eShop "what does CreateOrderAsync call" and "tests for AddOrderItem" (27k tokens, not reached: the test goes through a builder); juice-shop "what does placeOrder call" and "tests for isAuthorized"; cal.com "what does getScheduleHandler call" and the Next route; OrchardCore tests.
- **Graph miss (kept):** cal.com "POST /api/cancel": Next.js app-router routes are file-based (`apps/web/app/api/cancel/route.ts`), no route is modeled. Also not handled: tRPC conventions, `Route::get('x','Ctrl@m')` string handlers, dynamic dispatch, DI-container lookups.
- Quality caveats: `callers` on common names mixes in heuristic (`~`) and ambiguous (`?`) hits, e.g. juice-shop `isAuthorized` also lists the `data/static/codefixes` copies. The `?` marker is the honest "unresolved". Constructors are their own kind (`ctor`) so `find Class` returns the class first.

## 5. Test layer (class/function -> tests)

Own table `test_links(test_path, test_name, target_path, target_name, prov, hop, ts, stale)` in its own module, keyed by path + qualified name so it survives re-parsing and renames.
- Tests are detected declaratively: C# `[Fact]/[Theory]/[Test]/[TestMethod]/[TestCase]`, JS/TS `it()/test()`.
- **static** (no coverage needed): tests whose body calls the symbol (`s1`) or through one hop (`s2`); a call through an interface also reaches its implementations. Re-derived when a test file changes or when a callee's resolution changes.
- **coverage**: `vetgate graph coverage <report> --fmt lcov|cobertura|json --test <name>` maps covered lines to the innermost function; provenance `coverage` + timestamp. When code or the test changes, the link is kept and marked **stale** (`!`) until the next coverage run; `tests --fresh` hides stale links.
- Query: `vetgate graph tests <symbol> | --file <path> | --diff <git-range>`. The last line is a ready command from the adapter's template: `dotnet test --filter "FullyQualifiedName~A|B"`, jest/vitest `files -t "a|b"`, phpunit `--filter`.
  ```
  F1=tests/Ordering.UnitTests/Domain/OrderAggregateTest.cs
  @F1
  96-106 test OrderAggregateTest.when_add_two_times_on_the_same_item_then_the_total_of_order_should_be_the_sum_of_the_two_items s2
  run: dotnet test --filter "FullyQualifiedName~OrderAggregateTest.when_add_two..."
  ```
- eShop static layer on the real repo: `tests Order.AddOrderItem` finds `OrderAggregateTest` and `NewOrderRequestHandlerTest` (both `s2`, through the test builder) for 161 tokens; grep + reading files spent 27k tokens and never reached them.
- **Coverage on real repos was not run.** eShop needs .NET SDK 11 (`global.json`; only 8 and 10 are installed). juice-shop has no `node_modules` (installing its dependencies was out of scope). The full pipeline was run end to end on a small xunit project instead (`python tools/graph_demo/demo.py <scratch>`; coverlet cobertura, one coverage run per test, 5 tests). Coverage found 15 covered functions, static 20, 13 in common: **static precision 0.65 (0.78 for direct `s1` links), recall 0.87**. Static over-approximates one-hop reach (e.g. `Shipping.Heavy` is tagged `s2` though the test never executes it; that is what the `s2` tag and the coverage upgrade are for) and misses helper-object chains. The JS lcov path is covered by a unit test only (c8 or node's `--experimental-test-coverage --test-reporter=lcov` produce what it reads).
- Coverage step to document for a project: run the suite once per test (or class) with coverlet (`--collect:"XPlat Code Coverage"`) or c8/lcov, then `vetgate graph coverage <file> --fmt cobertura|lcov --test <TestName>`.

## 6. Tests and compatibility
- `tests/test_graph.py`: 18 tests (incremental update, touch without re-parse, re-resolution of edges to changed files, delete, rename including the test layer, explicit file list, hard budget at 30/40/80/200 tokens, fallback outline through the graph, coverage stale/agreement, lcov mapping, adapter-built filter strings, CLI entry). Full suite result is in the final commit message.
- Existing scanning is untouched: `vetgate/cli.py` got a 3-line `graph` dispatch, `pyproject.toml` ships `lang/*.scm`, `.gitignore` adds `.vetgate/`.
- Windows note: Git Bash rewrites arguments that start with `/` (`/rest/user/login` becomes a `C:/Program Files/Git/...` path). Use `MSYS_NO_PATHCONV=1` or drop the leading slash.

## 7. Known limits / next
- Heuristic edges (`~`) are name-based; per-edge precision was not measured. Calls on locals of unknown type fall back to unique-name matching.
- MCP server: `cli.run_query(graph, args)`, `Q` and `tests_for` are plain functions returning records; not wrapped yet.
- Ambiguity: `callers X` lists every exact-name symbol; narrow with `Class.name` or `path::name`.


## 8. Refinement round (precision, size, Next.js, help)

Trigger: blind test on a real 6,460-file C#/TS repo, 15 navigation questions: grep 101k tokens 13/15 right; graph 68k tokens 14/15 right but answer precision 47/55 (extra wrong items from `~`/`?` edges). Rule: a change stays only if tokens go down and quality does not.

**Commands.** `find` is now `where` (`find` still works, hidden: it collided with a user hook). Every subcommand has a one-line output-format description in `--help` (`HELP` in `cli.py`).

**Precision.** `callers`/`callees`/`tests`/`route` show only resolved edges (`r`, and `^` via an interface with exactly one implementation), then one line `+7 unresolved (~3 ?4 ^?1): --all to list`. `--all` lists the rest, best evidence first (r, ^, ~, ^?, ?). Deeper levels (`--depth`) only follow shown edges unless `--all`. Test links: static links are computed at query time from the call edges (`conf` r/h), only `r` is shown by default (`~` tag with `--all`).
Resolution added (language-neutral core; the few language facts are data in the adapter or `.scm`):
- C#: properties, explicit-typed locals, `foreach`/`catch` variables feed the receiver type (`var` is skipped); `base.X()` searches the base classes only; `this.X()`/`base.X()` that is not in project code is external; `Path.Combine(...)` (Capitalized receiver with no project symbol of that name, adapter flag `capitalized_types`) is a library call.
- Interfaces: a call to `IFoo.Bar` also shows up in `callers Foo.Bar` marked `^` when `Foo` is the only implementation, `^?` (hidden by default) when there are several. `callees` replaces an interface method by its only implementation (`^`).
- `Class.method` lookups match whole name parts (`OrderService.Save` no longer also matches `IOrderService.Save`).
- TS/JS: `export * from`, `export {a as b} from`, `export default x`, `export {x as default}` are stored (`reexp`) and followed up to 6 files deep for named, default and namespace imports and for type lookups; monorepo workspace imports (`@scope/pkg/sub` found through `package.json` names); an import from a package outside the project is external (so an npm `classnames` no longer becomes an edge to a project function `classNames`).
- Next.js file-based routes: `app/**/route.ts` exporting `GET/POST/...` (function, `const POST = wrap(handler)`, `export {handler as GET}`), `pages/api/**` default export; route groups `(g)` and slots `@s` dropped, `[id]` kept. Appears in `route`.

**Size (section 3 DBs, fresh build, same code path).** What shrank: unresolvable/external calls are no longer stored (only `xnames`: name per file; a later definition with that name re-reads that file's refs), strings are stored once (`names`), receivers are stored as the one identifier that decides the type, `sig` without the repeated name, and the static test layer is no longer stored (it was the unbounded part: tests x hop-2 reach).

| repo | files | DB before | DB after |
|---|---|---|---|
| cal.com | 5,028 | 26.6 MB | 13.5 MB |
| OrchardCore | 7,377 | 45.6 MB | 21.4 MB |
| Umbraco-CMS | 18,233 | 164.2 MB | 51.1 MB |

The 518 MB private monorepo DB was not opened (blind set); its size per file (80 KB) is 10x these repos, which points at `test_links` (hop-2 static links) and external refs, both gone. Not verified on that repo.
Old databases are refused with a message (rebuild).

**Resolution effect (calib repos, same sources, edges stored):**

| repo | resolved r before -> after | heuristic `~` | ambiguous `?` |
|---|---|---|---|
| cal.com | 14,581 -> 20,623 | 8,532 -> 3,119 | 13,986 -> 10,431 |
| OrchardCore | 38,084 -> 38,135 | 10,543 -> 5,951 | 25,687 -> 16,531 |

**Own spot checks (questions of mine, not the blind set).** cal.com `callers classNames`: before 5 resolved + 259 `~` (29 of them the npm `classnames`): precision 235/264; after 231 resolved, none wrong (workspace import). OrchardCore `callers GetFullPath` (project method, 27 calls are `System.IO.Path.GetFullPath`): before 4 true of 31 listed, after 4 of 4. The price: C# calls on `var x = ...` locals stay `~` (hidden); on OrchardCore `GetEditableDefinition` 4 shown of 18 (the 14 hidden are real calls), `OpenRead` 2 of 9 (7/8 hidden are real). The `+N unresolved` line says so and `--all` gives them. Local-`var` type inference (needs method return types) would turn most of these into `r`.

**Query time** (in-process, OrchardCore, best of 4, old -> new): where 2.1 -> 2.6 ms, callers 41 -> 27 ms, callers (ext. name) 3.8 -> 4.6, callees 3.0 -> 4.6, tests 2.8 -> 12 ms (now computed live), route 10.3 -> 10.7, `callers --depth 2` 30 -> 23. CLI wall time is dominated by Python start (150-200 ms) and did not move. Build: cal.com 19.6 -> 7.9 s, OrchardCore 97 (loaded machine) -> 12 s.

**Not done / limits.** `callees --external` is accepted and ignored (external calls are not stored). An external-typed receiver whose type later appears in the project is only re-read when that file changes. No `var`-local return-type inference. The private monorepo DB size and token numbers need a rerun of the blind test.
