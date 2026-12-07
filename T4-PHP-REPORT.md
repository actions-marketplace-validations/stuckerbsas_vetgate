# T4 PHP: cross-file taint

Branch `t4-php`, local commits only. Engine: the existing PHP engine (taint.py, valueflow.py, security.py). No second engine, no name heuristics.

## Design
- `vetgate/languages/php/xfile.py` (new). Dependencies are merged in front of the scanned file (`?>` separators), the existing engine runs once on the merged source with `security.analyze(..., flow_only=True)`, and findings are mapped back to the exact file and line through segments.
- Index: composer.json (PSR-4, PSR-0, autoload.files) plus a bounded project walk (skips vendor etc., 25k files) plus PSR-4 derived from the scanned file's namespace. Interfaces and base classes map to a single implementer.
- Project root: .git / composer.json, then `vendor/autoload.php` include, then `scan_roots` (new option set by cli.py), then namespace-derived, then the file's directory.
- Dependency planning: BFS depth 3, max 5 files, 70 KB merged, 40 KB per file. Includes (`__DIR__ . '/x.php'`, `dirname(__FILE__)`), `use` (aliases, groups), parents, traits, interfaces, `new X`, typed params, functions via index. Relevance: called methods only. Gate: a request source in the file or a strong source in a dependency, and a kept dependency member that holds a sink or source call.
- Pruning: bodies of unreachable functions/methods are blanked (newlines kept, so lines hold) in dependencies and in the main file. Controls (validators, guards, casts) in small files are always kept.
- Findings: reported at the callee sink line only when a caller passes request data. Hook mode (`scope=diff`) drops what a dependency reports on its own.

## Interface changes
None to `vetgate/crossfile.py`. Additions: `options["scan_roots"]` in cli.py (backward compatible), `flow_only` argument in `php.security.analyze` (default False), `crossfile.reset()` also clears the PHP index through the existing state object.

## Engine changes (shared PHP engine, taint.py)
- `use X as Y` aliases; `(new X)->m()`; `$this->p = $typedParam` typing.
- Interface/abstract method resolves to its single implementation.
- Seeds `$this` properties of the receiver into the callee.
- Params typed int/float/bool are not tainted; `(string)` cast unwrapped.
- Guard-helper tag skips filesystem-probe helpers; a scheme-only regex is not a validator.
- `in_array` / `array_key_exists` confirm only their first argument (needle).

## Results
- Own practice (`fixtures/php_xfile`, 28 vulnerable + 16 safe, 2-4 files, half of the safe ones with the control in a third file): 44/44, in directory mode and in per-file mode. Test: `tests/test_crossfile_php.py`.
- Practice set 2 (`wt-vetgate-t4-practice2`, php): base 3/24 vulnerable, 0/12 false alarms. First measurement with the new module, before any change made for that set: 10/24. Final: 23/24 detected (20 at the labelled line), 0/12 false alarms. Miss: p2-php-023 (dispatch through a callable map).
- Held-out set (coordinator measurement): 2/18 -> 11/18, false alarms 0/9 -> 1/9.
- Public benchmark: 73% / 2% false alarms before and after, 0 cases changed.
- pytest: 806 passed (809 subtests). run_fixtures --skip-fp: all green.

## Calibration (new vs calib-t3b; lost = 0 everywhere; same-file findings unchanged everywhere)
| repo | ref | new | verdict |
|---|---|---|---|
| BookStack | 6 | 6 | no change |
| bWAPP | 182 | 184 | +2: http_response_splitting.php:31 open redirect (real, filter_var SANITIZE_URL does not stop it); nusoap.php:7867 code injection via PHP_SELF (FALSE: eval of generated proxy code) |
| DVWA | 54 | 55 | +1: HealthController.php:88 exec ping with php://input (real) |
| hackazon | 61 | 62 | +1: SignIn.php:73 HTTP_HOST reflected (real) |
| monica | 0 | 0 | no change |
| mutillidae | 83 | 93 | +10, all real: 5 SQLi in SQLQueryHandler/MySQLHandler (request values passed to query helpers), 5 XSS (user agent, referer, php://input, pagename) |
| Sylius | 12 | 14 | +2: referer-based redirect in CurrencySwitchController and StorageBasedLocaleSwitcher (arguable, medium) |
| woocommerce | 7 | 7 | no change |
| Vulnerable-Web-Application | 22 | 22 | no change |

New: 16. Real 13, arguable 2, false 1.
Note: an earlier build gave BookStack 7 findings; the extra one disappeared when the sink gate was tightened (not judged).

## Timings (paired base/new runs, same machine, concurrent, noisy: other agents running)
Wall seconds. Budget +30%.
| repo | base | new | change |
|---|---|---|---|
| BookStack | 98 | 109 | +11% ok |
| hackazon | 81 | 110 | +36% over |
| woocommerce | 414 | 662 | +60% over |
| monica | 81 | 148 | +83% over |
| bWAPP | 91 | 173 | +90% over |
| Sylius | 104 | 182 | +75% over |
| mutillidae | 85 | 194 | +128% over |
| DVWA | 7 | 15 | +100% (small, +8 s) |

The +30% budget is NOT met on most large repos. The same-file engine edits cost nothing measurable (150 monica controllers: 1.9 s vs 2.0 s). The cost is the merged runs (monica: 728 of 2449 files merged, 0 findings, about 52 s of merged analysis plus about 25 s planning). Levers left: skip merging when no dependency member can bind request data, cache per-dependency planning, cheaper fixpoint on merged sources. Caps (5 files, 70 KB) and the stricter sink gate (call syntax with an argument) were applied and did not change practice results.

## Limitations
- Callable-map dispatch, several implementers of one interface (not resolved), main-file lines offset by up to a few lines on 4 labelled practice2 cases.
- Index depends on composer.json or a namespace; plain include trees are covered via include resolution.

## Process incident
I once killed processes with a loose filter. Not repeated: only PIDs I started.
