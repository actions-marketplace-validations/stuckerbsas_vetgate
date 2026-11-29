# Performance rules (`--focus performance`)

Report-only: every rule is **low** severity, so it never blocks the default gate. Same rule ids in C#, Node/TS
and PHP. Engine: `vetgate/perf.py`; per-language API knowledge: `vetgate/languages/<lang>/performance.py`.
The focus has four loop rules. The function-structure metrics computed by the same walk, `DEEP_NESTING` and
`HIGH_COMPLEXITY`, belong to `--focus quality` (see below).
Low noise beats recall: a rule fires only with positive evidence (a declared list type, a DB-looking receiver,
an imported Eloquent model...). Suppress with `// vetgate-ignore: RULE` (PHP `#` works too).

```
vetgate src/ --focus performance --format text
```

## Rules

| Rule | Flags | Not flagged |
|---|---|---|
| `NESTED_LOOP_SAME_COLLECTION` | a loop (or `forEach`/`ForEach`/`array_map`/`->each` callback) inside a loop over the same collection, incl. `for (i < xs.Count)` + `for (j < xs.Count)` | different collections; `for (i < n)` with an unknown bound |
| `QUERY_IN_LOOP` | DB / ORM / HTTP call inside a loop over a collection (N+1), one finding per loop | `while`/`do` loops (polling, paging, retries); loops over chunks/batches/pages; the query that produces the loop's collection |
| `LOOP_INVARIANT_WORK` | C#: `string +=` on a string declared outside the loop, `new Regex(...)` in a loop, LINQ `.Count()` in a `for` condition. Node: `new RegExp(...)` in a loop, `Object.keys()`/`querySelectorAll()`/`.filter()`... in a `for` condition. PHP: `count()`/`sizeof()`/`strlen()`/`mb_strlen()` in a `for` condition | `i < arr.length` / `.Count` / `.Length` (property reads); regex built from the loop variable; static `Regex.IsMatch` (cached); PHP `preg_*` (cached) |
| `LINEAR_LOOKUP_IN_LOOP` | `Contains`/`IndexOf`/`Find`/`FindIndex`/`Exists` (C#), `includes`/`indexOf`/`find`/`findIndex` (Node), `in_array`/`array_search` (PHP) on a list inside a loop | `HashSet`/`Set`/`Dictionary`; strings; literal / constant arrays (small, fixed); lists the function caps by size (`list.Count < Max`); `Contains` inside an EF query lambda (becomes SQL `IN`) |

### What counts as a query (`QUERY_IN_LOOP`)
- **C#:** EF Core async terminators (`ToListAsync`, `FirstOrDefaultAsync`, `SaveChangesAsync`, `ExecuteSqlInterpolatedAsync`...);
  sync terminators (`ToList`, `First`, `Find`, `SaveChanges`...) only on a `db`/`_context`/`*Context` chain;
  Dapper methods (`security.DAPPER_METHODS`) on a connection; ADO `ExecuteReader/NonQuery/Scalar`;
  `HttpClient` methods (`security_web.HTTP_URL_METHODS` + `SendAsync`) on an `http*`/`*client` receiver;
  `list.ForEach(...)` / `Parallel.ForEach` callbacks count as loops.
- **Node:** `fetch`, `got`, `ky`, `axios(...)`, `axios.get/...`, `this.http.get` (Angular);
  Prisma `prisma.<model>.findMany/...`; Mongoose `Model.find/...` (file must import mongoose/mongodb);
  Sequelize `findAll/findByPk/...`; TypeORM `*Repository.find/save/...`; `pool/client/db.query()` (pg, mysql);
  `knex(...)`. `forEach`/`map`/`filter`/`reduce` callbacks count as loops (so `Promise.all(ids.map(fetch))` is flagged).
- **PHP:** `mysqli_query` and the other `security.SQL_FUNCS`; `$pdo/$db/$conn->query/exec`; `$wpdb->get_*/query/insert/update/delete`;
  `DB::table/select/...`; Eloquent `Model::find/where/first/...` when `Model` is imported from a `\Models\` namespace;
  `Http::get` (Laravel), Guzzle `$client->get`; `curl_exec`, `wp_remote_*`, `file_get_contents('http...')`.
  `array_map/array_filter/array_walk` and collection `->each/->map/->filter` callbacks count as loops.
  A prepared statement `->execute()` in a loop is the recommended batch pattern and is not flagged.

## Deliberate gaps
- **String `+=` in Node and `.=` in PHP are not flagged.** V8 concatenates with ropes and PHP appends in place
  when the string has one reference, so neither is quadratic in practice; `join`/`implode` is style, not speed.
- **C# `string +=`** is also the practices rule `STRING_CONCAT_IN_LOOP`; when both focuses run, only the
  practices finding is kept.
- PHP `count()` is O(1) on arrays; the `for` condition rule is about repeated calls, a common lint.
- No type inference: a list passed in without a declared type (`var x = Foo()`) is not a lookup candidate.

## Structure metrics (focus quality, low)

| Rule | Flags | Not flagged |
|---|---|---|
| `DEEP_NESTING` | `if`/`for`/`foreach`/`while`/`do`/`switch`/`try` nested deeper than `max_nesting_depth` (4) inside one function | `else if` chains (no extra level) |
| `HIGH_COMPLEXITY` | cyclomatic complexity above `max_cyclomatic_complexity` (15): 1 + if/loops/case/catch/ternary/`&&`/`\|\|`/`??` | expression lambdas count into their function; block-bodied lambdas (route handlers, callbacks) are measured on their own |

`OVERLONG_METHOD` (also quality) checks only the line count (`overlong_method_lines`, 80); branch density is
`HIGH_COMPLEXITY`'s job, so the two no longer overlap.

```toml
[thresholds]                     # defaults: vetgate/thresholds.py
max_nesting_depth = 4            # DEEP_NESTING: levels allowed
max_cyclomatic_complexity = 15   # HIGH_COMPLEXITY: complexity allowed
```
