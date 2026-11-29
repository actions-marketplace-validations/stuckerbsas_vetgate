# vetgate (npm launcher)

Thin Node.js launcher for [vetgate](https://github.com/stuckerbsas/vetgate), the local security and quality gate
for LLM-written code. The engine is the Python package `vetgate` on PyPI; this package contains no rules and no
analysis code. It finds the engine at run time and forwards arguments, stdin / stdout / stderr, exit codes and
signals unchanged.

## Requirements

- Node.js 18+
- Python 3.10+ with the engine: `pip install vetgate` or `pipx install vetgate` (same version as this package)

## Use

```bash
npx vetgate src/ --format compact
npm install -g vetgate     # vetgate, vetgate-hook, vetgate-pre-commit
```

## How the engine is found

Checked in this order on every run (no install scripts):

1. `VETGATE_BIN` (for `vetgate-hook` / `vetgate-pre-commit`: `VETGATE_HOOK_BIN` / `VETGATE_PRE_COMMIT_BIN`, else
   the sibling of `VETGATE_BIN`). An invalid value is an error, never skipped. On Windows it must be an `.exe`.
2. The console script on `PATH` (on Windows only `vetgate.exe`; this package's own npm shims are skipped).
3. `python -m vetgate` when the module is importable: `python`, `py -3`, `python3` on Windows; `python3`,
   `python` elsewhere.
4. Only with `VETGATE_NPM_EPHEMERAL=1`: `pipx run --spec vetgate==<version>`, then `uvx --from vetgate==<version>`
   (downloads from PyPI, so it is opt-in).

Nothing found: exit 127 with install instructions. Not executable: exit 126.

The project you run from is treated as untrusted (it is usually the repo being scanned). The untrusted root is
the nearest directory at or above the current directory that contains `.git`, `package.json`, `pyproject.toml`,
`composer.json` or a `*.sln` / `*.csproj` (the walk stops before the home directory and a filesystem root;
without a marker it is the current directory). Skipped `PATH` entries: relative ones, those inside the untrusted
root, and any `node_modules/.bin` at or above the current directory (also when running from home). The activated
`VIRTUAL_ENV`'s `bin` / `Scripts` stays usable unless it is a `node_modules/.bin`. `python` runs with
`PYTHONSAFEPATH=1` plus a bootstrap that drops the current directory from `sys.path`, so a planted `vetgate/` or
`json.py` is never imported.

Trade-off: an engine installed inside the project (a tools dir, a non-activated `.venv`, a local
`node_modules/.bin`) is not picked up from any directory of that project, and a stray marker file in a parent
directory widens the untrusted root to that parent. The nearest marker wins: from a sub-package with its own `package.json`, the
outer repo's directories outside that sub-package are not treated as untrusted. Run from another directory, activate the venv, or set
`VETGATE_BIN` (an explicit path is always used, even inside the project or a `node_modules/.bin`). Markers in the
home directory itself (a dotfiles repo) are ignored.

If the engine version differs from this package's version, one warning line goes to stderr
(`VETGATE_NPM_SKIP_VERSION_CHECK=1` hides it; it also skips the extra `vetgate --version` call).

## Local testing

```bash
cd npm
node --test                              # unit + end-to-end tests, no dependencies
node bin/vetgate.js --version            # needs the engine (pip install -e .. from the repo)
npm link && vetgate --version            # global link; undo with: npm unlink -g vetgate
npm pack                                 # vetgate-<version>.tgz
npx ./vetgate-<version>.tgz --version
```

## Release prerequisites (maintainers)

- Publish the same version to PyPI first; `npm/package.json` version must equal `pyproject.toml` (a test checks it).
- npm account with access to the package name (unscoped `vetgate` or a scope such as `@stuckerbsas/vetgate`).
- Publishing workflow (npm provenance via GitHub OIDC) is not set up yet.
