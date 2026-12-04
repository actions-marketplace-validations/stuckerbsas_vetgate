# training: data for the learned layer

Everything needed to train vetgate's own small model lives here. The model is a second layer on top of the
rules (principle 6 in `CLAUDE.md`): it ranks findings and confirms `low` candidates. It never deletes a
finding and never runs by default.

## What is in git and what is not

- In git: this README, the schema, and (later) the scripts that build the dataset and train the model.
- Not in git: `data/` and `models/` (see `.gitignore`). They contain code from other repositories and may
  contain secrets. They stay on the local machine.

## Layout

```
training/
  README.md          this file
  data/raw/          exports as they come: `vetgate feedback --export`, calibration JSON, scorer misses
  data/labeled/      one JSONL per source, in the schema below, after review
  data/splits/       train / validation / test, split by repository (never by line)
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
| `origin` | where the example comes from: `mark`, `codeql`, `calibration`, `blind-cases`, `juliet` |
| `repo` | repository name, used only to split the data |

`vetgate feedback --export FILE` already writes most of these fields.

## Where the examples come from

1. `vetgate mark fp|tp FILE:LINE --reason ...`: the strongest label. Use it every time a finding is judged.
2. CodeQL test cases: a finding on an expected alert is `tp`; a finding on a line CodeQL marks as safe is `fp`.
3. Calibration over real repositories: weak labels. Each one needs a review before it counts as strong.
4. Blind cases and Juliet: labeled by construction.

## Size targets

- First useful model: about 3,000 labeled examples, at least 200 per rule for the main rules, and at
  least 25% of them `fp`. Today there are fewer than 20 strong `fp` labels: that is the bottleneck.
- Model: a small code encoder with a classification head, 20 to 125 million parameters, 30 to 150 MB
  after int8 quantization. It runs on CPU or NPU in milliseconds.

## Rules

- Split by repository: an example from a repository in the test set never appears in training.
- Keep a fixed test set that is never used to tune anything.
- The acceptance test for any model: it must not hide a single real case of the test set.
