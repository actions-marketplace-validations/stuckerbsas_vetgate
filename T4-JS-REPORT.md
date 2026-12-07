# T4 JS: cross-file taint tracking

Branch `t4-js` (worktree `wt-vetgate-t4-js`). Local commits only, nothing pushed.
Commits: `f2d6b37` (core), `97923c3` (generality pass), plus the final perf/lazy commit.

## Design (the interface C# and PHP implement)

Language-neutral part: `vetgate/crossfile.py`. JS part: `vetgate/languages/nodejs/xfile.py`.

A language pack plugs in one `Provider` with three methods:

| method | job |
|---|---|
| `resolve(importer, spec) -> Path or None` | import / require / using / use specifier -> project file |
| `summarize(path, source) -> FileSummary` | cheap: export table + one `FnSummary` per exported function (params, `sqlish`, `htmlish`, `lazy` filler) |
| `compute_sinks(summary, path, source)` | expensive, only when a caller passes tainted data: fills `FnSummary.sinks` by running the pack's existing per-file engine with every parameter seeded with a marker origin |

Data shapes (all in `crossfile.py`): `Carrier` (param / field / own origin / safe kinds), `ReturnFlow`
(any + "leading" modes for SSRF/redirect), `SinkFlow` (param, field, kind, rule, file, line, chain), `FnSummary`
(returns, sinks, writes, lazy), `Export` (fn, class, instance, object, module, ref, call, interface), `FileSummary`.

Key ideas (reusable as is):
- Marker probing. A parameter is seeded with `@@P<fn>:<i>[.field]@@`. A finding whose source holds a marker means
  "that parameter reaches that sink". No second engine, no heuristics on names.
- Returns are probed the same way: markers that reach the return value give the `Carrier`s. Sanitizers and guards in
  the callee therefore apply (validator, allow-list, `Number`, parameterizing helper): the carrier is simply empty or
  carries `safe` kinds.
- Lazy and bounded: cache by (path, mtime, size) per project root, depth 3, cycle guard, file size and count caps,
  every exception means "no summary" (single-file behaviour). Per-function return probing is lazy (first use).
- Findings are reported at the callee sink line (`file` + `xfile` keys) with source "req.query.id via routes/orders.js:12"
  or "... -> returned by helper() (file:line)". `cli.py` routes them to the callee's result and replaces a weaker
  same-line finding; `hook.py` shows them in a separate "cross-file" block. Works for single-file scans and the hook.
- Pack must supply: import resolution, export table (CJS/ESM/TS/barrels/factories/classes/interfaces), call binding.

## What changed (round 2, generality)

- Factories returning objects of methods, composition roots, instances, static methods, object-of-functions exports.
- Renamed / destructured imports, multi-level barrels (`export *`, `module.exports = require(...)`), tsconfig paths.
- Handler passed by reference to a router (request-field flows from param 0).
- TS interface + implementation (implementer lookup), constructor DI.
- Middleware that stores request data on `req.x` / `res.locals.x` / `ctx.state.x` feeds later inline handlers
  (`FnSummary.writes` + `prepare`). Partial: see limitations.
- SQL text / HTML built in another file and executed / sent by the caller (`sqlish`, `htmlish`).
- Sinks fed by several parameters or fields: per-parameter and per-field probing (one finding only names one origin).
- Engine fixes found by practice2: `res.type('html').send(x)` / `res.set(..).send(x)` chains were ignored by the XSS
  rule; `list.map(assertField)` with a throwing allow-list callback now returns only listed values (false alarm gone).
- Perf: per-function return probing made lazy; "leading" probes skipped when the "any" probe is empty.

## Practice results

Own cases (`fixtures/nodejs_xfile`, 78 cases: vulnerable + safe): all pass, directory mode and single-file mode
(`tests/test_crossfile.py`). These are fitted to my own design, so they prove no generality.

Second practice set (written by someone else, `wt-vetgate-t4-practice2`, 24 vulnerable + 12 safe):

| version | detected | false alarms |
|---|---|---|
| base (before any T4 work) | 1/24 | 0/12 |
| commit `f2d6b37` (round 1), measured BEFORE changing anything this round | 8/24 | 1/12 |
| after round 2 | 14/24 (11 at the labelled line) | 0/12 |

Still missed (10): invoices repo via Fastify `register(..., {opts})` injection (002), axios instance created in the
composition file (007), Mongoose operator-object filters across modules (011, 034: NoSQL not tracked cross-file),
Koa `ctx.state` filters through a factory-returned middleware (014), EventEmitter bus (016), Fastify request decorator
(023), action-map dispatch (026), renderer object-map dispatch (032), `vm` compile through a renamed import and
wrapper (035).

## Benchmark (public, `benchmark/score.py`)

Base 73% detection / 2% false alarms; after 73% / 2%; 0 cases changed (`--compare`). No regression, and no gain:
the public benchmark has no cross-file cases.

## Calibration vs calib-t3b (new / lost, verdicts)

`lost` is 0 in every repo. cal.com references predate commit e20a583 (6 redirect findings), so "new vs ref" there
includes them; the list below is new vs base (the same tree without T4).

| repo | new | lost | notes |
|---|---|---|---|
| NodeGoat | 0 | 0 | |
| dvna | 0 | 0 | |
| juice-shop | 0 | 0 | |
| strapi | 0 | 0 | |
| server | 0 | 0 | |
| vulnerable-node | 4 | 0 | real |
| cal.com | 10 | 0 | 7 real-ish, 3 false |

vulnerable-node (all real, SQL string concatenation in `model/db.js`, the route passes request data in):
- db.js:14 SQL_INJ via routes/auth.js:25 (login): real.
- db.js:26 SQL_INJ via routes/shop.js:22 (search): real.
- db.js:101 SQL_INJ via routes/orders.js:52 (sort): real.
- db.js:114 SQL_INJ via routes/account.js:30: real.

cal.com:
- 7x LOG_SENSITIVE_DATA (5 api/v2 filters, request-id middleware, oauth2 filter) via `filterReqHeaders()`: the helper
  returns a header subset that still includes `Authorization`, and it is logged: real (low value, but true).
- feishucalendar/api/callback.ts:125 and larkcalendar/api/callback.ts:125 OPEN_REDIRECT via `decodeOAuthState()`:
  FALSE ALARM. The state is only returned after an HMAC nonce check bound to the session user; the engine cannot see
  that the validator rejects forged state.
- intercom/lib/isValidCalURL.ts:29 SSRF via configure/link.ts:20: FALSE ALARM. The callee tests the URL against a
  host-anchored regex and returns before `fetch`; the guard is not recognised when the parameter is the marker.

New findings: 11 real, 3 false.

## Timings (full scan, quiet machine, same venv, seconds)

| repo | before | after | change |
|---|---|---|---|
| juice-shop | 41.2 | 48.7 | +18% |
| strapi | 137.3 | 223.0 | +62% |
| cal.com | 121.2 | 170.6 | +41% |

Strapi and cal.com are over the 25% I wanted. The cost is probing exported functions (marker runs). Further levers
if needed: probe only functions that some caller actually reaches (already lazy), cap probes per file, or skip files
without any resolved callee in the project.

## Known limitations

- NoSQL operator objects (`$ne`) across files, EventEmitter / action-map / renderer-map dispatch, Fastify option
  injection, request decorators, and factory-returned middleware that writes request state are not covered.
- Validators that return the input only after an HMAC / signature check are not understood (2 false alarms above).
- Guards of the form `if (!regex.test(url)) return` inside the callee are not always honoured for SSRF in marker mode.
- JS/TS only. The `Provider` contract is the part C# and PHP reuse; `xfile.py` is the reference implementation.

## Round 3 (speed, guard functions in other modules, review fixes)

Practice2 (24 vulnerable / 12 safe): 14/24 detected, 0/12 false alarms (unchanged from round 2; nothing lost).
Tests: 802 passed, run_fixtures green, cross-file fixtures 83 cases (new: s34 boolean validator, s35 throwing
validator, v46 presence check is not a validator, v47 signed state with an unsigned field, v48 denylist helper is not
an SQL guard).

### Speed (demand-driven)
- `call_value` no longer fills a callee's return flow when no argument is tainted and the callee body mentions no
  request-like data (`FnSummary.readsrequest`). Return probing was already lazy per function; "leading" probes are
  skipped when the "any" probe is empty.
- Per-file budget `FILL_BUDGET_S` (1.5 s of return probing per file, kept on `FileSummary.fill_seconds`, so it lives and
  dies with the cache entry). Over budget, the function is marked `FnSummary.unknown`: callers get NO summary (generic
  single-file pass-through), never "returns nothing tainted". Trade-off: a pathological file costs at most 1.5 s of probing and
  its remaining functions behave like before T4 (fail-safe for detection, fail-open only in the sense of "as before").
- Timings, quiet machine, wall seconds (before = base without T4; the base itself moves +-25% between runs here):
  juice-shop 33.2 -> 32.1, strapi 134.6 -> 127.2, cal.com 153.4 -> 108.1 (an earlier base run of cal.com took 121.2).
  So the round-3 code is within noise of the base on these three. The earlier +41%/+62% came from eager return probing.

### Guard functions in other modules
- `FnSummary.guards` / `strict_guards` / `guard_text` (computed in `summarize`, no probing): a function VALIDATES parameter i
  if it throws when a content check of i fails, or returns only booleans built from such a check. "Content check" = the
  engine's own `RETURN_GUARDS` patterns (+ Number.is*/isNaN/isFinite/validator.*), so a null check (`if (!v) throw`) is not
  a validator (fixture v46).
- Strict guards (allow-list membership / anchored pattern the engine already trusts for same-file helpers) feed
  `_allow_check_paths` and `_assert_helper_paths`, so they protect every sink kind.
- Loose guards (hostname test, `.startsWith`, ...) count only for sinks whose own guard patterns match the helper's check
  text (`XFile.guard_call(call, patterns)`): a denylist `!s.includes('--')` never protects an SQL string (v48), a
  hostname test protects a fetch (s34). This addresses review point 2.
- SSRF/redirect: `URL_GUARDS` accepts `.test()` of a non-literal regex (literal scheme tests stay neutralized);
  `tainted_excluding` now also drops the fields of a validated name (seeded `url.url` leaked past a guard on `url`).
  Fixes intercom `isValidCalURL` (false alarm gone).
- Review point 1 (MAC/signature vouching for the parent object): removed. The `_derived_from` expansion is gone; only the
  operands of the check itself are guarded. `timingSafeEqual(`, `.verify(`, `.compare(` stay as RETURN_GUARDS patterns for
  the check operands. Consequence: cal.com feishu/lark `decodeOAuthState` stays reported. That is now judged correct
  (returnTo is not part of the HMAC input, and exempt app slugs return the state unverified). Fixture s36 was mislabelled; it
  is now `v47_signed_state_unsigned_field` and expects OPEN_REDIRECT.
- Review point 3: see Speed. The budget no longer produces an empty (clean) summary and no longer persists across scans.

### Interface changes (crossfile.py) since 857073c
Additive only; C# and PHP ports may ignore them (defaults keep old behaviour):
`FnSummary.lazy` (callable filling `returns`/`writes` on first use; call `fs.ensure()` before reading them),
`FnSummary.readsrequest`, `htmlish`, `writes`, `guards`, `strict_guards`, `guard_text`, `unknown` (no summary: behave as
unresolved callee), `FileSummary.fill_seconds`. Provider contract unchanged (resolve / summarize / compute_sinks).

### Calibration (round 3, vs base, lost = 0 everywhere)
- vulnerable-node: 4 new SQL_INJ in model/db.js, real.
- cal.com: 9 new (was 10): 7 LOG_SENSITIVE_DATA via filterReqHeaders (Authorization is logged: real), 2 OPEN_REDIRECT
  feishu/lark (defensible/real, see above). The intercom SSRF false alarm is gone.
- NodeGoat, dvna, juice-shop, strapi, server: 0 new.
Earlier "false alarm" verdicts for feishu/lark are withdrawn.

## Speed and false-alarm round (t4 vs t3)

- Work budget: lazy cross-file stages (summaries, return probes, marker analysis, call resolution) may use at most 8% of the scan time (floor 3s), one budget per scan. Refused work falls back to the single-file result and is never cached as clean. Env: `VETGATE_XFILE_JS_SHARE`, `VETGATE_XFILE_BUDGET`.
- `implements` index built once per project root. Expression-export memo. Extra marker passes only for functions that reached a sink.
- C#: callee resolved before reading the scope taint; string path test instead of `Path.is_relative_to`.
- n8n false PATH_TRAVERSAL removed by general rules: multer server paths (`file.path`, `destination`) are not client data (also through cross-file probes); `path.relative(resolve(base), resolve(x))` containment throw; `isValid*/is*Within ? v : fallback` pick; `Socket({fd})` is not a network peer; `returns_param` cache keyed by sink kind.
- Fixtures: s37-s40, v49, v50.
- CPU, paired t3 vs t4: server 92 vs 111 (+20%), strapi 99 vs 114 (+15%), cal.com 94 vs 112 (+20%), juice-shop 37 vs 41 (+9%), n8n 830 vs 993 (+20%).
- Calibration vs t3b: 0 lost. n8n: 0 new findings (10 false PATH_TRAVERSAL gone). cal.com: +14 new (OPEN_REDIRECT NestJS @Redirect, LOG_SENSITIVE_DATA headers, feishu callback redirect), all real.
- Public benchmark: 0 cases changed vs the previous branch result. Practice p2-js: 14/24 detected, 0/12 false alarms (same as before).
- Tests: pytest 808 passed, run_fixtures green.

## CWE-78 regression fix
- A parameter's `.path`/`.destination` carried the upload-path note but lost its own field marker, so `exec('x ' + opts.path)` called with `{ path: req.body.p }` was dropped. The field marker is now kept. Fixtures v51-v54 (cross-file CMD_INJ variants).

## Budget grace (lost cross-file CMD_INJ in short scans)
- A scan whose cross-file work was a large share of a short run hit the 3s floor and fell back to single-file reading: 47 cross-file CMD_INJ in a 64-case set became 37. The budget now starts after a 30s grace per scan (`VETGATE_XFILE_GRACE`); short scans are never limited. 47/47 restored.
- Paired CPU t3 vs t4 after the change: server +20%, strapi +10..22%, cal.com +18%, juice-shop +9%, n8n +9%. n8n: 0 new findings vs t3b.

## compute_sinks: extra passes cover every function
- Restricting the per-parameter and per-field passes to functions that already reached a sink hid flows: a sink fed by a constructor field (`this.dir`) named only the constructor's marker, so the `pack({base, name})` flow behind it was never probed. Back to all functions (fixture v55). Paired CPU: strapi +13%, server +18%, cal.com +25%, juice-shop +8%; n8n 0 new vs t3b.
