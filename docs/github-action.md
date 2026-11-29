# GitHub Action

Run vetgate in CI and show findings in GitHub code scanning.

```yaml
name: vetgate
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # SARIF upload

jobs:
  vetgate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # lets the PR diff use the merge base
      - uses: stuckerbsas/vetgate@v0
        with:
          focus: security
```

On `pull_request` only files changed vs the PR base are scanned. On `push` the whole `path` is scanned.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | latest | vetgate version from PyPI |
| `path` | `.` | file or directory to scan |
| `focus` | `security` | comma list: security, debug, quality, practices, performance |
| `min-severity` | vetgate default | low, medium or high |
| `diff` | PR base on pull_request | base ref; `none` forces a full scan |
| `fail` | `true` | fail the job on medium/high findings |
| `upload-sarif` | `true` | upload to code scanning |
| `sarif-file` | `vetgate.sarif` | report path |
| `python-version` | `3.12` | Python used to run vetgate |

Outputs: `sarif-file`, `findings` (medium/high count).

Pull requests from forks get a read-only token, so the SARIF upload may fail there; set `upload-sarif: false`
for those runs if needed. Low findings are reported but never fail the job.
