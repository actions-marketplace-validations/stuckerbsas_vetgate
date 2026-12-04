# vetgate benchmark

A public, tool-neutral set of small security test cases. Anyone can run vetgate on it, or run
CodeQL, Semgrep or any tool that writes SARIF, and compare the results on the same cases.

- 842 cases: 476 vulnerable, 366 safe (minimal pairs: most vulnerable cases have a safe twin).
- 56 weakness categories, 48 CWE ids, six language groups: C#, JavaScript/TypeScript, PHP, SQL, GitHub Actions, config (Docker, compose, env files).
- Ground truth is a CWE id and a label per case. It does not depend on vetgate rule ids.
- Pure Python standard library scorer. No network. Deterministic output.

**Read the [limitations](#limitations) before quoting any number from this folder.**

## Layout

```
benchmark/
  README.md          this file
  manifest.jsonl     one JSON line per case: the ground truth
  cwe_map.json       vetgate rule -> CWE table (made once), CWE alias groups, source statement
  score.py           scorer (SARIF in, rates out)
  cases/<language>/<id>/...   one self-contained folder per case
  results/vetgate-<version>.md and .json   the current vetgate numbers
```

A case is a handful of files (13 cases have more than one file), for example `cases/csharp/cs-cwe089-01/Controllers/UserSearchController.cs`.
Case ids look like `cs-cwe089-01` (language, CWE, sequence). The id does not reveal the label: look it up in the manifest.

### Manifest fields

| Field | Meaning |
|---|---|
| `id` | unique, equals the folder name |
| `language` | `csharp`, `javascript`, `php`, `sql`, `github-actions`, `config` (also the parent folder) |
| `cwe` | CWE of the weakness, for example `CWE-89` |
| `cwe_alt` | optional extra CWE ids that also count as a detection (vulnerable cases only) |
| `category` | short human name, for example "SQL injection" |
| `label` | `vulnerable` or `safe` |
| `files` | paths relative to the case folder |
| `locations` | vulnerable cases: `{file, line}` of the sink (best effort, may be empty for missing-control weaknesses) |
| `multi_file` | the case has more than one file |
| `set` | which blind set the case came from (`v3-csharp`, `v3-nodejs`, `v3-php`, `v3-packs`, `v4-packs`) |
| `origin` | original folder name in that set |
| `note` | the writer's one-line description of the case |
| `vetgate_rule` | **a hint only, not part of the neutral ground truth.** The vetgate rule the case was written for. The scorer never uses it. |

CWE assignments are in `cwe_map.json`. They were chosen once by the vetgate maintainers from the MITRE CWE catalog (the weakness each rule describes).
No tool output was used to pick them, and they were not validated against the tags CodeQL or Semgrep actually emit.
Weaknesses with no sensible CWE (code quality, performance, accessibility, design hygiene) are not in the benchmark.
A few alias groups (for example `CWE-614` and `CWE-1004`, `CWE-78` and `CWE-77`) are treated as the same weakness, so a tool is not penalised for tagging a parent or sibling id.
The groups were written from the maintainers' knowledge of the ids other tools tend to use, not from tool output. They are the place to challenge if a tool's tags are not credited.
`UNSAFE_FILE_UPLOAD` cases also accept CWE-22 and `WEBSHELL_PATTERN` cases also accept CWE-78 (`cwe_alt`): the documented vetgate overlap, where the same line is reported under the more specific rule.
`cwe_alt` is symmetric: it counts for a detection of a vulnerable case and for a false alarm on a safe case.
The CWE-730 (regex injection) and CWE-1333 (ReDoS) pair is deliberately not an alias group: they are different weaknesses. (A first run showed an alias there crediting a ReDoS finding on a regex-injection safe case; it was removed.)

## Run vetgate

From the repository root, with vetgate installed (`pip install -e .`):

```
python benchmark/score.py --run-vetgate --report out.md --json out.json
```

It takes about five minutes (one scan per case, 6 parallel jobs by default; `--jobs N`).
Each case is copied to a private temporary folder, given an empty `.git` directory and scanned as its own project root with
`--focus all --min-severity low --no-config --no-baseline --include-tests --format sarif`.
That isolation is needed because some vetgate rules (missing rate limit, CSRF, security headers, `.gitignore` checks) read project-wide facts, and vetgate treats a folder holding `.git` as the project root.
The case folders in the repository carry no `.git`, so nothing leaks between cases.
`--vetgate-cmd "vetgate"` or `--vetgate-cmd "python -m vetgate"` chooses the command. `--save-sarif FILE` keeps the merged SARIF.

## Score another tool

1. Run the tool and write **SARIF 2.1.0**. The artifact URI of each result must contain the case folder name (`cs-cwe089-01`) as a path component.
   Scanning `benchmark/cases` (or one language folder) as a tree gives that automatically.
2. Score it:

```
python benchmark/score.py --sarif results.sarif --tool-name mytool --report mytool.md --json mytool.json
```

`--sarif` accepts several files or a directory. Examples (not run by the vetgate maintainers for this release, adapt to your setup):

```
# Semgrep
semgrep scan --config p/security-audit --sarif --output semgrep.sarif benchmark/cases

# CodeQL, JavaScript/TypeScript (one database per language; C# can use --build-mode=none)
codeql database create db-js --language=javascript-typescript --source-root benchmark/cases/javascript
codeql database analyze db-js codeql/javascript-queries:codeql-suites/javascript-security-extended.qls --format=sarif-latest --output=codeql-js.sarif
```

If you want per-case isolation for a tool that uses project-wide context, scan each folder separately and pass all the SARIF files (or a directory of them) to `--sarif`.

### How a case is matched

- A result belongs to a case when the case id is a component of the result's file URI.
- A result carries a CWE when its rule has one: `external/cwe/cwe-089` style tags (CodeQL), `CWE-89: ...` tags (Semgrep), SARIF `relationships` to a CWE taxonomy, or result tags.
- For rules without CWE metadata, give a map: `--rule-map my_rules.txt`, lines `tool_rule=CWE-89` (comma separated for several, `#` comments).
  The scorer prints the rules that fired without any CWE (they cannot match any case).
- **Vulnerable case: detected** when the tool reports the case's CWE (or a mapped rule, an alias, a `cwe_alt`) anywhere in the case folder at or above `--min-level`.
- **Safe case: false alarm** when the tool reports the case's CWE (or an alias, or a `cwe_alt`) anywhere in the case folder at or above `--min-level`. Findings with other CWEs in a safe case are ignored.
- `--min-level note|warning|error` (aliases `low|medium|high`), default `warning`. The level is the result's SARIF `level`, else the rule's default level, else `warning`.
  vetgate maps low to `note`, medium to `warning`, high to `error`. The report also gives the numbers at any level (`note` and above).
- Results marked suppressed are ignored. `--language csharp` scores one language only.
- Not part of the score: findings with other CWEs, how many findings a tool reports, speed. The report adds a location check (does a finding fall within 3 lines of the labelled sink) for information.

`--compare previous.json` prints the headline change and every case whose outcome (TP, FN, TN, FP) changed since a previous JSON result.

## Current vetgate numbers

Full tables: [`results/vetgate-0.12.0.md`](results/vetgate-0.12.0.md) and `.json`.

| Language | Vulnerable | Detection, medium and above | Detection, any level | Safe | False alarms, medium and above | False alarms, any level |
|---|---|---|---|---|---|---|
| C# | 148 | 72% | 95% | 113 | 1% | 3% |
| JavaScript/TypeScript | 141 | 70% | 89% | 108 | 4% | 5% |
| PHP | 133 | 76% | 93% | 100 | 1% | 3% |
| SQL | 12 | 83% | 100% | 9 | 0% | 0% |
| GitHub Actions | 16 | 62% | 100% | 12 | 0% | 0% |
| Config | 26 | 65% | 96% | 24 | 0% | 4% |
| **Total** | 476 | **72%** (342/476) | **93%** | 366 | **2%** (6/366) | **3%** |

Why two columns: vetgate keeps its heuristic and business-logic rules (IDOR, admin route without role, unbounded export, missing authentication and others) at `low`, which never blocks a commit.
A low finding is reported but is not a gate decision. The first column is what the gate acts on, the second is what vetgate reports at all.
These rates are not comparable to other tools unless you use the same `--min-level` for them.
Ten of the 342 medium-and-above detections are credited to a documented overlap (a file-upload case reported as path traversal, a webshell case reported as code injection), not to the rule the case was written for.

## How the cases were written

- Four agent writers (language models), one per area (C#, Node.js, PHP, packs), each able to read only the vetgate rule documentation (`docs/rules/*.md`).
  They had no access to the detector code, to earlier cases or to earlier results.
- Per rule: 4 vulnerable cases and 3 safe cases (`v3-*` sets). The `v4-packs` set (CSRF, cookies, ReDoS, security headers, weak crypto) is a smaller set written the same way for rules added later.
- Safe cases are written as minimal twins of vulnerable ones: same shape, with the fix applied (a parameter, an allowlist, a limiter, a header). They are meant to be hard for a noisy tool.
- Each case lives in its own folder. Some carry a `Program.cs` or `app.js` that wires a limiter or a middleware, so the absence rules can be tested.
- Line numbers of the sinks come from the writers. For method-level and absence rules they are a guess; treat `locations` as approximate.

### Curation (what was dropped)

Starting point: 1,283 candidate cases from the five sets above. Kept: 842.

| Dropped | Cases | Why |
|---|---|---|
| Rules with no neutral CWE | 420 | Quality, performance, accessibility and design rules (for example `DEEP_NESTING`, `ASYNC_VOID`, `DB_NO_PRIMARY_KEY`, `DOCKER_IMAGE_LATEST`). A CWE-based comparison cannot score them. This includes `PAID_API_UNBOUNDED` (14 cases, JavaScript and PHP): a paid API call inside a loop is a cost-control concern, and mapping it to CWE-770 was a stretch; it was first mapped, then reclassified after reading the PHP cases. |
| Credential-shaped strings | 12 | Cases containing provider-format tokens or private-key blocks (AWS, GitHub, Stripe, Google, Azure storage keys, PEM). They are the point of those cases but cannot live in a public repository (secret scanners block them). Most "known token format" hardcoded-secret cases are therefore gone, which weakens the CWE-798 category (7 vulnerable cases remain, all with generic passwords, a hex secret or a database URI; none matches a provider format). |
| Wrong on their own terms | 6 | A label that does not hold up: HMAC-SHA1 for signing, `setTimeout` with a constant string, a PHP class method that is not a handler, a coupon counter with no cap to race, an export service method that is not an endpoint (all labelled vulnerable), and a safe upload case that checks the extension but uses the client file name unsanitised (path traversal). |
| Near-duplicates | 3 | Same label, text similarity of 0.92 or more with a sibling case. |

Older, single-file blind sets (`csharp`, `nodejs`, `php`, `packs`) also exist in the project history. They are not included: their labels went through three correction rounds, vetgate's recall work was driven by them, and they overlap the v3 rules.
The empty `.git` folders the writers used to isolate cases were removed; the runner recreates that isolation (see above).

Every vulnerable case vetgate misses and every safe case it flags was read once more after the first full run (45 cases, plus the 6 above).
The judgment for each ("vetgate gap", "case is wrong", "debatable") is kept by the maintainers. Cases were not changed to make vetgate pass. Two scoring decisions were made after the first full run and are stated above: the removed CWE-730/1333 alias, and the `PAID_API_UNBOUNDED` reclassification.
Detected cases and correctly-passed safe cases were **not** reviewed one by one, so a label error that happens to agree with vetgate's behaviour can still be present.
If you find a wrong case, please open an issue with the case id; wrong cases are dropped, never edited to fit a tool.

## Limitations

- **This is not an independent comparison.** The cases were authored by the vetgate project. The writers were blind to the detector code, but they were guided by vetgate's own rule list and rule documentation,
  so the cases cover what vetgate has rules for, in the shapes its documentation describes. That favours vetgate's rule coverage. A tool with other strengths (for example deep cross-file taint) is not shown to its best advantage.
- **The independent yardstick is the CodeQL test suites.** vetgate's accuracy is measured separately against CodeQL's own test cases, outside this folder.
  The latest published figures are in `CHANGELOG.md` (0.12.0: JS 70% recall at 92% precision, C# 93% recall at 90% precision, against CodeQL's cases); the target is in `CLAUDE.md`.
  Use those for claims of recall and precision. Use this benchmark to compare tools on the same cases, to track regressions, and to find gaps.
- **The sets were used while vetgate was developed.** Recall work on vetgate followed earlier runs of these cases, so vetgate's numbers here are partly in-sample. The `v4-packs` set in particular was written for rules vetgate had just gained.
- **Label quality.** Labels come from the writers and from reading the rule documentation, with one partial review (misses and false alarms only, see above). Some cases are debatable on their own terms.
  Weaknesses with no single sink (missing control, absent header, missing rate limit) depend on what the case folder contains; a tool that looks at deployment context outside the folder sees less than a real project would show.
- **Small numbers per category.** Most categories have 4 to 24 vulnerable cases. Per-category percentages are noisy; judge by totals and by language.
- **CWE matching is coarse.** A tool that finds the right line under a different CWE does not get credit, and a tool that reports the right CWE on the wrong line does (the location check is informational).
  The alias groups and the `cwe_alt` field soften this but do not remove it.
- **Not measured:**
  - cross-file or cross-service data flow (cases are small and self-contained; only 13 have more than one file),
  - noise on real applications (the false-alarm rate here is measured on short, clean, minimal-pair snippets, not on large codebases),
  - performance, speed, and incremental/diff behaviour,
  - dependency vulnerabilities (SCA), secrets in provider formats (see the curation note), and languages vetgate does not support,
  - quality, performance and accessibility rules.

## Add or fix a case

A case is a folder under `cases/<language>/` plus one line in `manifest.jsonl`. Use fake values only: nothing may look like a real provider token
(`tests/test_benchmark.py` fails on credential-shaped strings, using the same patterns vetgate itself uses). Keep it small and self-contained.
`python -m pytest tests/test_benchmark.py` checks the manifest, the files and the scorer.

## Repository hygiene

- `vetgate .` on the repository root does not scan `benchmark/cases`: the root `.vetgate.toml` has `exclude = ["benchmark/cases/**"]` (the post-edit hook and the pre-commit hook honour it too).
  The built-in `fixtures/` folder is skipped by name in `vetgate/core.py`; `benchmark` is not added there, because a user's own `benchmark/` source folder must keep being scanned.
- The two project-wide walks (`vetgate/globallimit.py`, `vetgate/projectfacts.py`) read every file under the repository root, and they do not read `.vetgate.toml`. They skip a folder named `benchmark`, like `fixtures`:
  without that, the limiters, CSRF and helmet mentions inside the cases silence the absence rules on this repository (11 existing tests and `run_fixtures.py` failed).
- The folder is not part of the PyPI wheel or sdist: the package list is `vetgate*` only (`[tool.setuptools.packages.find]`) and there is no `MANIFEST.in`.
  `tests/test_benchmark.py` skips itself when `benchmark/` is absent.
