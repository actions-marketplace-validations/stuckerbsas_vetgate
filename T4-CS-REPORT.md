# T4 C#: cross-file taint tracking

Branch `t4-cs` (worktree `wt-vetgate-t4-cs`). Local commits only, nothing pushed.
Commit trailer is `Co-Authored-By: Claude Sonnet 5.5` (the harness named Sonnet 5.5, the task text said Opus 5.5).

## Design

C# files do not import each other, so a call is resolved by type, not by import.

- `vetgate/crossfile.py` is reused unchanged (Provider, FileSummary, FnSummary, Carrier, SinkFlow, cache, depth limit,
  cycle guard, silent fallback). The C# pack is `vetgate/languages/csharp/xfile.py` (new, ~1500 lines).
- No second taint engine. Callee files run through the existing per-file engine (`TaintAnalyzer`, `security.analyze`).
- Project index (bounded, cached per project root): classes, interfaces, records, base lists, methods, extension
  methods, `const string` values, files that write `HttpContext.Items`, callers by name. Built with a regex pass, no AST.
- Receiver type -> target: declared type of the receiver (field, ctor parameter, primary ctor, local, `new`, `var`),
  interface -> all implementers (all of them when there are several), base class methods, static helpers, extension
  methods (`this` parameter, receiver is argument 0), `partial` classes, same-name classes disambiguated by nearest path.
  MediatR-style `Send(request)` -> the handler whose `IRequestHandler<TRequest,...>` argument is the request type.
- Marker probing: every parameter of every method of a callee file is seeded with `@@P<byte>:<i>@@`; a finding whose
  origin holds a marker means "that parameter reaches that sink". Same for returns (lazy, per method, per sink class so
  a check inside the callee that clears only some classes is respected).
- Reported at the sink line in the callee file, only when a caller passes request data (`xfile` + `file` keys, routed by
  the existing foreign-finding code in `cli.py` / `hook.py`).
- Controls in other files are respected: validator returning a cleaned value, allow-list lookup, `int.Parse` /
  `Guid.TryParse`, boolean validator in an `if` / early return, throwing guard, resolver + `StartsWith` check. A call to
  a resolved method whose summary shows nothing flows out of it is clean.
- Also covered: records / DTOs and `[FromBody]` members, methods returning request data (HttpContext accessors),
  repositories building SQL / paths / URLs / commands, Razor Pages, minimal APIs, `HttpContext.Items` (a filter or
  middleware stores request data, a controller reads it, keys resolved through `const string`), message types handed
  over a `Channel` to a `BackgroundService` (member-level), webform inputs.
- Reverse caller review (precision): a speculative "text parameter" SQL finding in a public method is lowered to low
  when every resolved caller (tests excluded) provably passes non-request data. An unresolved call of the same name
  makes the answer "unknown" (finding kept), and "not tainted" is not accepted as clean unless the argument is a
  literal / constant / number / parsed value / call with a summary that shows nothing flows.
- Name-based pieces that remain: `_is_test_path` (callers in test files are ignored by the reverse review),
  `_generic_like` (`T[A-Z]*` and 1-2 letter type names are generic parameters), and the engine's own sanitizer-name
  list, which `call_value` still consults when a resolved callee has no return flow at all. The resolver itself
  (type index, binding, summaries) does not depend on file, folder, class or method names.

## Interface changes

None. `vetgate/crossfile.py`, `tests/test_crossfile.py` and the JS pack are untouched.
Engine hooks (all guarded by `self.xf is not None`, single-file behaviour unchanged): `common.py` (call value,
validators, marker seeds, Items / queue seeds, `_out_carry` Items), `security.py` (`_origin` on origin SQL findings),
`csharp/__init__.py` (analyze wrapper, review, `_origin` stripped).
One engine speed fix that also benefits single-file runs: `_is_operation` walked the whole file for every public method;
it is now computed once per file (same result).

## Practice data

Own: `fixtures/csharp_xfile/` 31 vulnerable + 25 safe cases (2-4 files each), 10 of the 25 safe ones keep the control in a
third file (s03 s04 s05 s06 s08 s13 s22 s23 s24 s25) and 2 more in a second file (s10, s14); the target of half was
not reached. Tests: `tests/test_crossfile_cs.py` (directory scan + one scan per file, robustness: relative scan path,
mtime cache, memo key, broken files). All pass.

Second set (`wt-vetgate-t4-practice2/cases/csharp`, 24 vulnerable + 12 safe), measured BEFORE touching anything for it:

| | detected | false alarms |
|---|---|---|
| base (before this work) | 7 / 24 | 1 / 12 |
| first implementation (`b82386b`, before tuning on it) | 20 / 24 | 2 / 12 |
| final | 24 / 24 | 0 / 12 |

The last row is fitted on that set (Items bag, queue carry, per-kind guards, review precision were added after reading
its misses), so it is not a generality figure; the middle row is the closest to one. 3 detected cases are located
>3 lines from the labelled line (engine line conventions, not changed).

## Gates

- Full pytest: 808 passed; `run_fixtures.py`: all green, its false-positive step skipped (no FP target configured).
  Both, the benchmark and the practice2 run were repeated on the final commit.
- Public benchmark `benchmark/score.py`: detection 73% -> 73%, false alarms 2% -> 2%, 0 cases changed.

## Calibration (new vs calib-t3b, file/line/rule)

Small repos (dvta, WebGoat.NET, dvcsharp-api, SAST-Benchmark, eShop) were run on the final commit. jellyfin, Umbraco and
OrchardCore were run one commit earlier (the last commit only changed the reverse review: unknown without summaries /
over budget, no capital-letter rule, per-analyzer memo).

| repo | new | lost | verdict |
|---|---|---|---|
| dvta | 0 | 0 | same |
| dvcsharp-api | 0 | 0 | same |
| SAST-Benchmark | 0 | 0 | same (0 findings both) |
| WebGoat.NET | 0 | 2 | both lost are t3b false alarms (`UpdateCustomerPassword`: int + Base64 value in SQL) |
| eShop | 1 | 0 | real: SSRF in `GrantUrlTesterService.cs:14` (request `Url` / `GrantUrl` fetched, only a same-origin check) |
| Umbraco-CMS | 0 | 0 | same |
| jellyfin | 0 | 0 | same |
| OrchardCore | 5 | 0 | all 5 judged false: 4 PATH_TRAVERSAL in `ShellConfigurationSources.cs` (chain SetupAsync -> UpdateShellSettingsAsync -> SaveSettingsAsync: the path is the tenant name from server-side shell settings; the request `model` only fills the setup context object that is passed whole); 1 OPEN_REDIRECT in `Tenants/AdminController.cs:448` (admin-only tenant URL) |

Total: 1 new real, 5 new false, 2 lost (both false alarms of the old run). No `@@P` or `_origin` leaks in any output.

## Timings (warm, base and new back to back, nothing else running where possible)

Back to back on the same machine (other agents were running too, so +-10% noise):

| repo | before | after | change |
|---|---|---|---|
| eShop | 3.6 s | 6.7 s | +3 s (+86%) |
| jellyfin | 80-88 s | 112 s | about +30-35% |
| Umbraco-CMS | 421 s | 492 s | +17% |
| OrchardCore | 966 s | 1282 s | +33% |

The +30% limit is NOT met on eShop (+86%), jellyfin (about +35%) or OrchardCore (+33%); it is met on Umbraco. On a
small repo the extra is a few seconds, all of it the cross-file stage. The owner decides: accept it, or lower
`VETGATE_XFILE_BUDGET` / the 8% share and lose some resolution on big repos. Before the speed fixes jellyfin was 4.8x and Umbraco more than 5x slower.
Bounds: a cheap syntactic gate before resolving a call, lazy stages only when an argument can be tainted, callee files
> 200 KB not resolved, > 120 KB not probed (> 40 KB when already 2 files deep), stat / summary lookups reused for 20 s,
call values memoized, `_is_operation` computed once per file (a pre-existing O(methods x nodes) cost), and an adaptive
work budget (the lazy stages may use at most 8% of the time since they first ran, minimum 3 s, `VETGATE_XFILE_BUDGET`).
Past the budget a call is left to the engine's own reading (never taken as clean).
The budget is wall-clock: on large repos which calls get resolved depends on machine load, so findings can differ
between runs, and the zero new findings on jellyfin and Umbraco may partly mean the budget ran out there.

## Review fixes during the work (security review of the commits)

- Oversized / too-deep callee: used to `return` and look like "no sinks"; now it raises, the summary stays unresolved,
  nothing is cached as done, and the depth-dependent skip marks the chain partial.
- Pre-filter before resolving a call (`_plainly_clean`): now conservative (this. prefix stripped, webform inputs,
  engine request-source check, seeded members); regression cases v29, v30.
- Memo of call values: first keyed by taint-map size (could return a stale "clean" when an entry was swapped for
  another); now keyed by the taint entries for the names the call mentions, cleared on every seed round; tests
  `test_memo_key_follows_contents_not_size` and fixture v31. Both fixes are in the final code.

## Limitations

- Whole-object taint: an object that holds some request members is tainted as a whole when passed across files (OrchardCore false alarms).
- Custom escape helpers are only understood when the single-file engine understands them (LDAP escape, regex validator for LDAP are not).
- Reflection, DI by string, `Func<>` registrations, event buses other than Channel / MediatR style are not followed.
- Work budget is time based on huge repositories.
