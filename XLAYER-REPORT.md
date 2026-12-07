# Cross-layer graph (branch `graph-xlayer`)

UI call -> HTTP route -> handler -> table, in one cheap query. Output stays compact (chars/4 tokens, hard `--max-tokens`).

## Design (language-neutral)
- **Per-language rules live in `lang/*.scm`** (new captures, documented in `adapters.py`): `@http` (client primitive), `@httpcand` (path-like first argument), `@httpfwd` (parameter forwarded), `@urlconst`, `@sql` (string that may hold SQL), `@dbuse` (ORM access), `@model` / `@modelctx` / `@totable` / `@modelalias` (model -> table), `@tabledef` (migrations). Adapter data: `write_re` (ORM write verbs), `table_conv`. Files without a grammar (`.sql`, `schema.prisma`) use a text reader (`Adapter.text`).
- **Neutral core**: `xlayer.py` (URL parts -> path key, SQL scanner, table naming), `xbuild.py` (joins), `xquery.py` (queries). No framework or project names in the core.
- **Storage**: only raw per-file facts (`x_http, x_use, x_sql, x_model, x_def`), deleted with the file like symbols. Cross-file joins are **derived tables rebuilt wholesale** (`x_tab`, `x_edge`) at the end of any update that touched a file holding such facts or a route (0.3 s on the private monorepo). Nothing resolved across files is stored with the file, so editing either side is picked up (tests cover client edit, server edit, SQL edit, delete). `SCHEMA_VERSION` 3: an older DB is refused with a clear message instead of answering empty.
- **Path key**: lower-case, query stripped, `{id}` `{id:long}` `:id` `[id]` `${x}` -> `{}`; catch-all -> `**`; an unknown leading base expression is dropped; a placeholder glued to a literal (`/ad-users${qs()}`) is a suffix, not a param; same-file string constants are substituted (`this.host + '/'`).
- **HTTP wrappers are derived, not named**: a function whose own parameter is the URL of a primitive (or of another wrapper, to a fixpoint) is a wrapper. Calls to it with a literal path are client calls.
- **Tiers**: `e` exact = primitive/wrapper call, same segments, verb known or unique, no param-vs-literal mismatch. `h` (`~`) = prefix-adjusted match, unconfirmed callee, verb guessed, mismatch. `a` (`?`) = several routes tie. Table edges: `r` exact (SQL name validated against a defined table; EF receiver type resolved to the context class) vs `h` (`~`, receiver type not resolved). `r` means "no write seen": tracked-entity writes through `SaveChanges` look like reads.
- **Defaults**: `route` shows exact/ambiguous UI callers and says `@ui~ N heuristic: --all`; tests are hidden from UI lists and touchers unless `--all`.
- **SQL validation**: a table found in SQL text is kept only if the project defines it (CREATE TABLE/VIEW in `.sql`, migrations, or a model mapping). This kills CTE names, aliases, `EXTRACT(x FROM c)`, prose. If a project defines no tables at all, names are kept as `~`.
- **EF mapping**: `ToTable`, `[Table]`, `Entity<T>().ToTable`, `EntityTypeBuilder<T>` configure methods, `DbSet` names; default name picked among {name, snake_case, plural} by what the project defines (majority vote for the unvalidated ones).

## CLI
- `vetgate graph table <name>`: `table T wN rM uiK testT`, then writers, UI call sites, readers (`@rt` = routes that reach the toucher, up to 4 call hops).
- `vetgate graph route <path>`: existing line plus ` T w:a,r:b@2 @ui F:Screen`. `@2` = hops from the handler (shown only when >1).
- `vetgate graph path <route|file|symbol> <table>`: shortest chain `<call|handler|http`; `--all` allows heuristic hops.
- `vetgate graph stats` now has an `x` block. Note: Git Bash rewrites a leading `/` argument into a Windows path; quote as `'GET /x'` or drop the slash.

## Measurements (this machine, loaded by other agents; CPU seconds are the fair number)
| repo | files | build CPU | base CPU | DB MB (base) |
|---|---|---|---|---|
| private monorepo | 8,065 (6,466 base + 1,599 .sql) | 98.8 s (wall 100) | 60.1 s | 62.0 (59.4) |
| cal.com | 5,631 | 23.5 s | n/a | 14.0 |
| juice-shop | 680 | 4.2 s | n/a | 3.6 |
| eShop | 554 | 1.4 s | n/a | 1.2 |
Private monorepo +64% CPU, +4% DB. Measured on 150 C# endpoint files: extraction +40% with the new captures (Python-side string predicate and ORM-chain captures); the rest is the 1,599 `.sql` files and derived-table work. Not optimized further. The 29 s figure of the old report was a quiet machine; the base here is 60 s on the same code, so compare only the ratio.

| | private monorepo | eShop | cal.com | juice-shop |
|---|---|---|---|---|
| routes | 799 (793 `Map*` calls in source) | 29 keyed | 185 keyed | 251 |
| client calls found (primitive or derived wrapper) | 819 | 52 | 823 | 765 |
| matched to a route | 731 (89%): 663 exact, 63 heuristic, 5 ambiguous | 39 (75%) | 342 (42%) | 612 (80%): 365 exact, 57 h, 190 ambiguous |
| unconfirmed candidates (callee not a known wrapper) | 504 (287 matched, all `~`) | 4 | 935 | 558 |
| derived wrappers | 8 | 0 | 11 | 5 |
| tables (nodes) | 617 | 19 | 132 | 22 |
| tables with a code edge | 496 | 10 | 83 | 22 |
| defined tables (SQL CREATE, unique) / model mappings | 616 / 875 rows | 0 SQL / 17 | 130 / 149 | 0 SQL / 43 |
| table edges exact / heuristic | 14,439 / 3,250 | 38 / 4 | 2,077 / 366 | 184 / 0 |
| SQL names dropped (not a defined table) | 749 | 0 | 106 | 2 |

Not covered, reported as uncovered, not special-cased: tRPC (cal.com, most of its 58% unmatched), generated REST resources (juice-shop `finale` endpoints), `app.use('/prefix', router)` mounts (prefix-adjusted `~` match only), Azure Functions `HttpTrigger(Route=)`, views reached only through stored procedures, EF writes through change tracking, PHP (no xlayer rules yet; the adapter needs only a `.scm` section).

## Precision spot check (private monorepo, 28 edges read in code)
- Exact UI call edges `e`: 8/8 correct (path, verb and route read in the source line).
- Heuristic UI call edges `h`: 6 sampled; 2 real (a test asserting an `apiFetch` call, a `/v2/consent` string compare in a test is not), 4 noise (`includes('/x')`, `startsWith`, router `navigate`). Heuristic edges are therefore hidden by default and always marked `~`; do not trust them.
- Table edges `r`: 9/9 correct (EF `db.Organizations`, `db.MachineSnapshots`, raw `INSERT INTO`/`FROM` in strings). Table edges `h`: 6/6 correct (mostly receivers created through a factory, so the type was not resolvable).
- Weak spot found: transitive tables (`@3`) go through any resolved call, so a helper that touches `organizations` appears on many routes (marked with its hop count; depth is the knob).
Sample is small (28), so read it as "no systematic error found in exact tiers", not as a rate.

## Five example outputs (private monorepo unless noted; tokens = chars/4)
1. `table ad_objects` (default budget): 744 tokens, answers "who writes it, which routes, which screens/hooks": 3 writers, 33 UI call sites (`useAdUsers`, `useAdObjects`, ...), 24 readers, 40 test touchers hidden. Grep equivalent: `ad_objects|AdObjects` has 148 hits in 40 .cs files (~4.5k tokens of lines) and says nothing of routes or the portal; each route and each portal hook needs further greps.
2. `route 'GET /v2/ad-users'` (500 cap): handler, callees, `T r:ad_objects,r:organizations,r:work_tasks@2 @ui F6:useAdUsers` in about 150-190 tokens per route. Grep: route file + endpoint file + `ad-users` in 6 portal files (15 hits) + SQL strings inside the handler: 3 files read in full (thousands of tokens).
3. `route 'POST /v1/ad-objects'`: 117 tokens: `T rw:ad_objects,r:machines`.
4. `path Portal/src/api/users.ts work_tasks`: 80 tokens, 4 hops: `useUndoAction <http POST /v2/accounts/{..}/undo-action/{taskId} <handler UndoAction -> table work_tasks r`. Grep: no practical equivalent (three codebases and a naming convention).
5. juice-shop `route user/login`: ~150 tokens: `T w:baskets,r:users,r:hints@3 @ui UserService.login`. cal.com `table bookings`: 351 tokens under a 400 cap.

## Known limits
- Build +64% CPU on the private monorepo (see above).
- Exact only when the callee is a primitive/wrapper; a project that wraps `fetch` in an object method with the URL in a second argument is missed (first argument only).
- Method-name matching of ORM verbs for Sequelize/Prisma is a regex list in the `.scm`; unknown ORMs need their own lines.
- Commit attribution: the task asked for "Claude Opus 5.5"; the harness instruction for this session gives "Claude Sonnet 5.5" and takes precedence, so commits carry that line.

## Exact lines and snippets (follow-up)
- Every hop has its exact line (`@L`, `@a/b/c`): UI call, route declaration, data-access statement. Stored per file, derived edges rebuilt on update (test inserts lines above both sides).
- `table`, `path`, `route` append code snippets: the exact line +-`--ctx N` (default 3, `--ctx 0` = off), read from the working tree at query time (always fresh, no update needed). Format: header `F2 163-169`, rows ` 163| code`, target `>166| code`. Indentation trimmed, lines cut at 160, blank runs collapsed, windows of the same file merged, one region per distinct location. Budget: main text is rendered first at 60%, snippets get what is left (exact hops first, heuristic last), the main text then re-renders with the rest; dropped ones are counted in `+N snippets omitted`. Whole answer stays <= `--max-tokens`.

## Mapping site and screens (follow-up 3)
- Each table node now lists where it is mapped/defined, with exact line and snippet: `map Entity -> table @L` (explicit: EF `ToTable`/`[Table]`/`Entity<T>().ToTable`, Prisma `@@map`, Sequelize `tableName`), `set Entity -> table @L` (named by convention: DbSet / model name; entity shown when it differs from the table name), `def -> table @L` (CREATE TABLE in `.sql`/migrations). Derived table `x_site` (schema version 4: rebuild old DBs).
- UI callers go up to the screens/components that call the data hook/function (up to 3 levels, other files first, tests hidden unless `--all`): `ui2 Screen <hook @call/use/use`; the lines are the call and the uses of its result (`m = useX(); m.mutate(..)`, `{ run } = useX(); run(..)`). In `route`: `@scr`. In `path`: after the table line. Capped, with `+N more ui callers`.
- Needed a resolver fix: `paths` aliases in `tsconfig.app.json`/`tsconfig.base.json` (split tsconfigs, `@/...` imports) were not resolved, so no component ever showed as a caller (+2.6k resolved refs on the private monorepo).

## Columns (follow-up 4A)
- Each data-access hop lists the columns it touches: `w(status,updated_at)@92` (written), `r(id,title)@13` (read), `wr(..)` mixed (the list shown is the written one). A trailing `~` after the list (`w(a,b)~`) = names guessed from code, the table's schema is unknown. Also in `route` (`w:work_tasks(status,updated_at)@92`) and `path` (`-> table t w(..)`).
- `table T --col C`: only accesses that touch column C (norm-matched: `UpdatedAt` = `updated_at`); header says `col=C` and how many accesses carry no column info (`+N accesses without column info`).
- Sources. SQL text (any host language): INSERT column list and UPDATE ... SET left sides are exact; for one-table statements the SELECT list and WHERE/ORDER/GROUP names are read candidates. EF/LINQ: `SetProperty(x => x.Col, ..)`, member assignments and object initializers in the function (writes); lambda members in the statement and `Select(x => new {..})` (reads). Change tracking: `var row = await db.T.First(..); row.Col = v; SaveChanges()` is also recorded as a write of Col (needs the variable bound to the access and the Save in the same function). JS: Prisma `data/select/where`, Sequelize `update({..})`/`attributes`, Knex `select/where/update('col')`, tracked `row.col = x; row.save()`.
- Known columns come from `CREATE TABLE`/`ALTER TABLE ... ADD COLUMN` (any `.sql`, SQL strings, migrations), EF migration `table.Column<..>` lists, Prisma model fields (`@map`). When the table's columns are known, names it does not have are dropped (kills `dto.X = ..` noise); when unknown, the names are kept with `~` and capped at 8. A tracked-entity write with no known columns becomes a heuristic edge.
- Storage: raw `cols` on `x_use`/`x_sql`, per-file `x_col`; derived `x_edge.cols`. Schema version 5 (old DBs are refused with the usual message). Incremental: a changed `.sql`/code file marks the cross-layer rebuild (test).

## Coverage without URL strings, routines (follow-up 4B)
- RPC routers (tRPC style, `.scm` only). Server: `router({ key: <chain>.query|mutation|subscription(handler), child: childRouter })` in any `*outer*(...)` call: each procedure is a route symbol `QUERY /key` (inline handler = the route's callees; `await import('./x.handler')` destructuring now counts as an import), and `key: childRouter` mounts are stored (`x_rpc` side m). Client: `root.a.b.c.useQuery/useMutation/useInfiniteQuery/invalidate/fetch/...` -> chain `a.b.c`. Match in xbuild: full mounted path = `e`; one side a suffix of the other (>= 2 segments) = `e`; last two segments equal only = `h`; ties are `a` (<= 4) else dropped. A single last segment never matches (too many `get`/`list`).
- GraphQL. Server: `Query:/Mutation:/Subscription:` resolver maps (pairs or methods) and NestJS-style `@Query()/@Mutation()` decorators = routes `QUERY /field`. Client: ``gql`...` `` documents (const or inline): root fields of each operation; `useQuery(CONST)`, `client.query({query: CONST})` use the const. Matched by (operation kind, root field).
- Generated REST clients (NSwag style): `urlBuilder_.Append("v2/x/{id}")` is a primitive, the verb comes from the one `new HttpMethod("GET")` / `HttpMethod.Post` / `method: 'X'` in the same function. Orval/openapi-typescript clients already carry their URL strings (covered by the wrapper rules).
- RPC and GraphQL routes are never matched by URL (QUERY/MUTATION/SUBSCRIPTION are excluded from the HTTP match). Stats in `xstats`: `rpc_found/rpc_e/rpc_h/rpc_a`, `gql_found/gql_e/gql_a`.
- SQL routines. `CREATE FUNCTION/PROCEDURE/TRIGGER/VIEW` in `.sql` files and in SQL strings (migrations) are nodes (`function f`, `procedure p`, `trigger t`, `view v`; `table <name>` finds them like a table). Body scope: Postgres `$tag$ .. $tag$`; T-SQL/MySQL until `GO` or the next `CREATE`; a view or a trigger that only names its function ends at `;`. Tables read/written inside belong to the routine (edge kind `p`: routine -> table r/w, routine -> routine x, trigger -> table o), not to the code or script around it. Views now reach their base tables.
- Calls: `SELECT fn(..)`, `FROM fn(..)`, `CALL p`, `EXEC p`, `PERFORM f`, a function call anywhere in a statement, `CommandType.StoredProcedure` strings (C#). Candidates are only kept when a routine of that name is defined somewhere (builtins and undefined names produce nothing). In `route`/`path`/`table`, a route that calls a routine reaches the routine's tables (`x:close_task`, `w:tasks`); `table T` lists the routines that touch T with the routes of their callers.
- Loose SQL: INSERT/UPDATE/DELETE/MERGE and calls in `.sql` scripts are edges from the script file (shown last, `sqlN` in the header, first 3 + `+N more sql scripts`, never mixed with code writers).
- Fixed on the way: `FROM fn(x)` used to match the table `fn` minus its last letter (name backtracking before the `(` lookahead).

### Measured (follow-up 4B)
| | before | after |
|---|---|---|
| Private monorepo UI calls matched | 731/819 (89%) | 730/819 (89%), +192 routines/views as nodes |
| eShop | 39/52 (75%) | 39/52 (75%) |
| cal.com (REST + tRPC) | 342/823 (41%) | 339+272 / 823+353 = 611/1176 (52%); tRPC alone 272/353 (77%), 58 routines |
| juice-shop | 612/765 (80%) | 612/765 (80%): `finale` generated resources still uncovered |
- Build CPU, same machine and moment, old vs new code: PrivateApi 98.4 s -> 94.9 s, PrivatePortal 55.3 s -> 55.0 s (whole-monorepo numbers drift 75..185 s with machine load; compare only back-to-back runs). DB: the private monorepo 63.8 MB (was 63.5 before 4B, 59.4 base), cal.com 14.4 MB, eShop 1.2 MB, juice-shop 3.6 MB. Schema version 7.
