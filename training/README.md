# training: data for the learned layer

Everything needed to train vetgate's own small model lives here. The model is a second layer on top of the
rules (principle 6 in `CLAUDE.md`): it ranks findings and confirms `low` candidates. It never deletes a
finding and never runs by default.

## What is in git and what is not

- In git: this README, the schema, `build_dataset.py` (collects and labels the data) and, later, the training script.
- Not in git: `data/` and `models/` (see `.gitignore`). They contain code from other repositories and may
  contain secrets. They stay on the local machine.

## Layout

```
training/
  README.md          this file
  build_dataset.py   the pipeline (stdlib + vetgate): codeql, calibration, caselog, split, stats
  data/labeled/      one JSONL per source (codeql, calibration, caselog), in the schema below
  data/unlabeled/    findings nobody has judged (calibration over production repos): to be reviewed, never guessed
  data/reports/      how many candidates fell in each bucket, what was dropped and why (JSON, one per source)
  data/splits/       train / validation / test, split by repository (never by line); manifest.json = frozen groups
  models/            trained weights and the ONNX export
```

## Schema (one JSON object per line)

| Field | Meaning |
|---|---|
| `rule` | vetgate rule id, e.g. `SQL_INJ` |
| `language` | `csharp`, `nodejs`, `php`, ... |
| `severity` | severity vetgate gave it |
| `code` | the lines around the finding (secrets redacted, fail closed) |
| `line` | line of the finding inside `code` |
| `source`, `guard`, `sink` | the why-fields vetgate produced |
| `label` | `tp` (real) or `fp` (false alarm) |
| `label_strength` | `strong` (a person or a benchmark said so) or `weak` (inferred) |
| `origin` | where the example comes from: `mark`, `caselog-auto`, `codeql`, `calibration`, `blind-cases`, `juliet` |
| `repo` | group used only to split the data: a repository name or id; for `codeql` the query family (CWE directory plus its first sub-directory), e.g. `codeql-js/CWE-089/untyped` |
| `ref` | provenance for review: `<repo or test dir>/<relative path>:<line of the file>` (never an absolute path) |
| `bucket` | which rule of the pipeline produced the label, e.g. `tp_expected_exact`, `fp_spurious_marker` |

`label` is the string `tp` or `fp` (`null` only in `data/unlabeled/`). `line` is 1-based inside `code`.
`ref` and `bucket` were added with `build_dataset.py`, and `origin` gained `caselog-auto` (automatic fixed / suppressed
outcomes of the case log, weak). `vetgate feedback --export` still writes label 1/0 and no repo; `build_dataset.py caselog`
joins it with the log records to add them.
`vetgate feedback --export FILE` already writes most of these fields.

## How to build it

```
python training/build_dataset.py --out DIR codeql --checkout PATH_TO_CODEQL_CHECKOUT
python training/build_dataset.py --out DIR calibration --dir CALIBRATION_RESULT_DIR [--vulnerable a,b,c]
python training/build_dataset.py --out DIR caselog [--include-weak]
python training/build_dataset.py --out DIR split          # run once the labels are final: the test set is frozen
python training/build_dataset.py --out DIR stats --write STATS.md
```

Every `code` is the same window as the case log (6 lines each side, `feedback._window`) with the same redaction;
an example is dropped, and counted in the report, when the window is empty (secret rules, config files), a line was
collapsed by redaction, a line is longer than 400 characters or anything still looks like a credential. Examples are
deduplicated by (repo, rule, hash of the redacted code); two different labels for one key drop both.

## Where the examples come from

1. `vetgate mark fp|tp FILE:LINE --reason ...`: the strongest label. Use it every time a finding is judged.
2. CodeQL test cases (a checkout is passed on the command line; no CodeQL code is stored here). Expected alerts are the
   rows of the `.expected` files plus inline `// $ Alert` markers, as in the benchmark scorers.
   - `tp` strong: the finding is on the line of an expected alert (`tp_expected_exact`).
   - `tp` weak: within 3 lines of one (`tp_expected_near`: review showed these are often the safe twin of the alert)
     or on a `$ MISSING: Alert` line (`tp_missing_marker`).
   - `fp` strong: the line carries a `$ SPURIOUS: Alert` note (CodeQL itself says it is a false alarm; notes arguing
     the finding is still right are skipped), or an inline `// OK` / `GOOD` / `SAFE` marker with no expected alert of
     that query within 10 lines.
   - `fp` weak: the same marker closer than 10 lines, a standalone marker comment above (`fp_safe_block_above`), or no
     expected alert within 10 lines in a file that has some (`fp_weak_far_from_alerts`).
   - Never labeled: unmatched near an alert, files with no expected alert at all (CodeQL may simply not model the
     source), threat-model test directories, units with no parsed expectations, marker next to an alert.
3. Calibration over real repositories: only the deliberately vulnerable apps get a label (`tp`, weak); findings in
   production repositories go to `data/unlabeled/` and are never guessed.
4. Blind cases and Juliet: labeled by construction.

## Size targets

- First useful model: about 3,000 labeled examples, at least 200 per rule for the main rules, and at
  least 25% of them `fp`. Today there are fewer than 20 strong `fp` labels: that is the bottleneck.
- Model: a small code encoder with a classification head, 20 to 125 million parameters, 30 to 150 MB
  after int8 quantization. It runs on CPU or NPU in milliseconds.

## Rules

- Split by repository: an example from a repository in the test set never appears in training.
- Keep a fixed test set that is never used to tune anything. `split` writes `splits/test.jsonl` and the group
  assignment (`manifest.json`, seeded sha256) once; later runs never change them, new repositories only go to
  train / validation, and new examples of a test repository are ignored.
- The acceptance test for any model: it must not hide a single real case of the test set.
