# GitHub Actions workflows (`actions` pack)

Files: `.github/workflows/*.yml` / `*.yaml`. The pack reads lines (no YAML library) and runs in the CLI, the
post-edit hook and the pre-commit gate.

| Rule | Severity | Focus | Flags |
|------|----------|-------|-------|
| `GHA_SCRIPT_INJECTION` | high | security | `${{ github.event.issue.title }}` or another attacker-controlled field expanded inside `run:` or an `actions/github-script` `script:`. Fields: issue / PR / comment / review / discussion title or body, PR head ref / label, commit messages and authors, `github.head_ref`, `workflow_run` head branch. A bare boolean (`${{ github.event.pull_request.draft }}`) is not reported, but `&&` / `||` / `format()` / `join()` / `toJSON()` with such a field is. The text is pasted into the script before it runs. Fix: pass it through `env:` and use `"$VAR"`. |
| `GHA_PR_TARGET_CHECKOUT` | high | security | a `pull_request_target` / `workflow_run` workflow that checks out the pull request's head (`ref: ${{ github.event.pull_request.head.sha }}`, `github.head_ref`, `refs/pull/...`, `merge_commit_sha`, `repository:` set to the head repository, or `gh pr checkout` / `git fetch ... pull/` in `run:`): untrusted code runs with secrets and a write token |
| `GHA_PERMISSIONS_BROAD` | medium | security | `permissions: write-all` |
| `GHA_PERMISSIONS_BROAD` | low | security | no `permissions:` block in the file: the token gets the repository default |
| `GHA_ACTION_UNPINNED` | low | security | a third-party `uses: owner/repo@v1` / `@main` that is not a 40-character commit SHA, or `docker://image` without a digest. `actions/*`, `github/*` and local `./` actions are not flagged. |
| `GATE_BYPASS` | low* | practices | `continue-on-error: true`; `git commit / push --no-verify` or `HUSKY=0` in a `run:` step or a shell script (`*.sh`, `*.bash`) |

\* Shown once by the post-edit hook when just added (see docs/rules/agentic.md).

**Calibration (2026-11).** Workflows of 10 public repositories plus vetgate's own: 0 medium+. Lows: 58 missing
permissions blocks, 58 unpinned third-party actions and 14 `continue-on-error`.
