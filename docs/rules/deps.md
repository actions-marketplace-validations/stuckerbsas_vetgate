# Dependency rules (manifests and lockfiles)

Two rules, one module (`vetgate/deps/`), four ecosystems: NuGet, npm, Composer (Packagist) and PyPI.

| Rule | Focus | Network | Severity |
|---|---|---|---|
| `DEPENDENCY_VULNERABLE` | `deps` (opt-in) | yes, OSV.dev | from the advisory (see below) |
| `DEPENDENCY_UNPINNED` | `security` | no | low (never blocks) |

## Network promise

`deps` is the **only** check in vetgate that uses the network. Everything else stays 100% local and offline.

- `deps` is not part of `security` (the default) and **not part of `all`**: it runs only when named
  (`--focus deps`, `--focus all,deps`, `vetgate deps`, or `focus = ["deps", ...]` in `.vetgate.toml` for CLI runs).
- It **never** runs in the post-edit hook (`vetgate-hook` strips `deps` even if `.vetgate.toml` asks for it) or
  in the git pre-commit hook (`vetgate-pre-commit` / `hooks/pre_commit.py` use `--focus all` and set `VETGATE_NO_NETWORK=1`).
- `VETGATE_NO_NETWORK=1` is a hard off switch: the deps focus is skipped with a note.
- `--offline` answers from the local cache only.
- Only ecosystem, package name and version are sent, to `https://api.osv.dev/v1/querybatch` and
  `/v1/vulns/{id}`, with the user agent `vetgate/<version>`. No paths, repo or project names, hostnames.
- Never sent: the root project of a lockfile (`""` in package-lock, uv virtual / editable projects), workspace /
  link / file / git entries, yarn `0.0.0-use.local`, and packages resolved from a non-public registry
  (npm `resolved` not on registry.npmjs.org / registry.yarnpkg.com; pnpm `resolution` with a `tarball` on another
  host, or `type: git`, `directory:`, `commit:`; poetry `[package.source]` or uv `registry` not on pypi.org).
- **Private wins:** a name seen from a private source in any manifest of the scan is never sent, even when another
  manifest lists the same name without a source.
- **Composer:** only packagist.org is public. Every composer.json repository other than a `composer` repository on
  packagist.org / repo.packagist.org (vcs, git, github, gitlab, bitbucket, path, artifact, package, another composer
  repository such as Private Packagist `repo.packagist.com`..., whatever its host), `"packagist.org": false` and any
  entry of unknown shape is a custom (private) repository. A composer.lock package is sent only when its
  `notification-url` is on packagist.org, or, when composer.json declares no custom repository (or is absent),
  every dist / source URL is on github.com / api.github.com / codeload.github.com / gitlab.com / bitbucket.org
  (where packagist.org packages download from; an entry with no URL is not sent). Never sent, whatever the
  `notification-url`: `type: path` or a `path` dist / source, a name provided by a `path` / `package` repository,
  a dist / source URL under a declared repository URL (GitHub zipball / codeload URLs are matched to
  `github.com/<owner>/<repo>`). An unreadable composer.json counts as declaring custom repositories. Global Composer
  config (`~/.composer/config.json`, `COMPOSER_*`) is not read. `composer.json` without a lock: with any custom
  repository, none of its packages are sent, because the source of each package is unknown without the lock.
- **requirements*.txt:** `--index-url` / `--pypi-url` / `-i` not on pypi.org makes every package of the file
  private. Any `--extra-index-url` not on pypi.org, `--find-links` / `-f`, `--no-index` and a `-r` / `-c` URL do too
  (pip may pick a package from either index, so the names are possibly private). Long options match by unambiguous
  prefix as in pip (`--ind`, `--extra`, `--no-i`, `--py`), on any line and anywhere on it. Fail closed: an
  unknown or ambiguous option (`--bogus`, `--e`, `--no-`) or a line that cannot be split makes the file private;
  the other options pip accepts in a requirements file (`-r`, `-c`, `-e`, `--pre`, `--hash`, `--trusted-host`...)
  do not. pip applies index options to the whole install, so an option in a file included with `-r` / `-c` counts
  for the including file, and the included files' packages are private too. Indexes set in `pip.conf` or
  `PIP_INDEX_URL` are not read.
- **NuGet:** `nuget.config` (any case) from the manifest folder up to the git root (closest first, `<clear/>`
  hides farther files). A source not on api.nuget.org (another host, a local folder or share) is private. With
  `<packageSourceMapping>`, ids matching a private source's patterns are never sent. Without a mapping nothing tells
  which id comes from which feed, so vetgate skips ids whose first dotted segment matches the private feed name, the
  feed URL's organization (`pkgs.dev.azure.com/<org>/...`), or a scanned project name (`Contoso.App.csproj` ->
  `Contoso.*`); generic prefixes (`Microsoft`, `System`, `Azure`...) are never derived. **Limitation:** other
  private ids are still sent (they simply get no match): list them in `[deps] private_packages`.
- Not detectable, so those names are sent (they simply get no match): private GitHub / GitLab / Bitbucket
  repositories used as Composer vcs sources, and private PyPI indexes set outside the requirements file. List those
  names in `[deps] private_packages`.
- npm scopes whose `.npmrc` (`@scope:registry=`) or `.yarnrc.yml` (`npmScopes.<scope>.npmRegistryServer`) points to a
  non-public registry are skipped automatically; a private default `registry=` / `npmRegistryServer` skips every
  npm package of that project. Files are read from the manifest folder up to the git root (not `~/.npmrc`).

## DEPENDENCY_VULNERABLE

A package version with a known OSV advisory (GHSA, CVE aliases, MAL- for malicious packages).

- **Duplicates:** OSV returns PyPI advisories twice (GHSA and PYSEC aliases of each other); the GHSA record is kept.
- **Severity:** GHSA label `CRITICAL`/`HIGH` -> high, `MODERATE` -> medium, `LOW` -> low, missing -> medium,
  `MAL-*` -> high. The package takes its most severe advisory. **Dev-only** packages go one level lower
  (npm `devDependencies` / lockfile `dev: true`; `devOptional` counts as prod because it can ship, composer `require-dev` / `packages-dev`, NuGet test projects and
  `developmentDependency="true"`, Python dev groups and `requirements-dev*.txt`).
- **Message:** `source` = `package@version (ecosystem, prod|dev)`; `guard` = `upgrade to X or later`, where X is
  the lowest version that fixes every advisory (the fix of the range that contains the current version), or
  "no fixed version published"; `reason` = advisory ids, CVEs and summaries.
- **Location:** the line of the package in the manifest or lockfile. NuGet central versions point at the
  `Directory.Packages.props` line.
- **Dedupe:** the same package@version in several files is reported once (a prod occurrence first, a manifest
  over a lockfile), with `also in ...` in `sink`. It is dev only if every occurrence is dev.
- Withdrawn advisories are ignored.

Default threshold: medium when the run has only `security` / `deps`, so low advisories (and dev-only moderate
ones) are listed with `--min-severity low` but do not block.

## DEPENDENCY_UNPINNED (low, offline)

A dependency that accepts any version, so the next release (or a compromised one) installs silently:

- `package.json` without a lockfile next to it: `*`, `latest`, `x`, empty, `>=` / `>` with no upper bound.
- `composer.json` without `composer.lock`: `*`, `dev-master`, `dev-main`.
- `requirements*.txt`: any requirement without `==` (bare names, `>=`, `~=`).
- NuGet: floating versions (`*`, `1.*`, `10.0.*`) and ranges without an upper bound (`[1.0,)`), in csproj or
  `Directory.Packages.props`.

`pyproject.toml` ranges are not flagged (ranges are the norm for libraries). Runs on CLI scans (full scans walk
the targets; `--diff`, `--files-from` and the pre-commit hook check only the listed manifests); the post-edit hook
does not run it.

## Parsed files

| Ecosystem | Files | Exact versions taken from |
|---|---|---|
| NuGet | `*.csproj` / `*.fsproj` / `*.vbproj` `PackageReference` (`Version`, `VersionOverride`, child `<Version>`), `Directory.Packages.props` (central, found by walking up to the git root), `packages.lock.json`, `packages.config` | exact or `[x]`; floating / ranges / `$(Var)` skipped |
| npm | `package-lock.json` / `npm-shrinkwrap.json` (v1-v3), `yarn.lock` (v1 and berry), `pnpm-lock.yaml` (v5-v9), `package.json` | lockfiles; `package.json` only when no lockfile is next to it, and only exact versions |
| Composer | `composer.lock`, `composer.json` (only without a lock, exact versions only) | lock `version` (`v` stripped; `dev-*` branches skipped) |
| PyPI | `requirements*.txt`, `pyproject.toml` (`[project]`, optional deps, PEP 735 groups, `tool.uv`, poetry groups), `poetry.lock`, `uv.lock` | `==` pins and lock versions; `pyproject.toml` only without a lock next to it |

Ranges are never resolved (that would guess); they are counted in a note ("N entries without an exact
version skipped"). Without a lockfile, NuGet transitive dependencies are not checked (enable
`RestorePackagesWithLockFile` to get `packages.lock.json`).

A `package.json`, `composer.json` or `pyproject.toml` is superseded by a lockfile in its directory or any parent
up to the git root (workspaces / monorepos), so workspace members are neither parsed nor flagged.

Skipped directories: everything in the core ignore list (`node_modules`, `bin`, `obj`, `vendor`, `.git`, `dist`,
`build`, `.venv`, `venv`, `.yarn`, `.next`, `.nuxt`, `fixtures`, `coverage`...), plus `.vite`, `site-packages`,
`.tox`, `.nox`, caches, and the agent copies `.claude`, `.worktrees`, `worktrees`.

## Cache and failures

- Cache: `$VETGATE_CACHE_DIR`, else `%LOCALAPPDATA%\vetgate\osv` (Windows) or `$XDG_CACHE_HOME/vetgate/osv`
  (`~/.cache/vetgate/osv`). TTL 24 h. Stale entries are used when the network fails or with `--offline`.
- Batches of 500 queries, 15 s per request, 90 s for the whole run, 8 parallel detail fetches.
- Network errors, timeouts, bad JSON, a corrupt cache or an unwritable cache dir never crash and never fail the
  gate: the run reports `notes` (JSON) / `-- deps: ...` lines on stderr (text, compact), e.g.
  "OSV lookup unavailable ... cached results used" or "N package(s) not checked (offline, not in cache)".
  Notes go to stderr for text, compact and sarif. A package whose advisory details could not be fetched is still
  reported (medium), with "advisory details unavailable" as the guard.
- JSON report: `deps` = {manifests, packages, checked, vulnerable, skipped_versions}.

## Configuration (`[deps]` in `.vetgate.toml`)

```toml
[deps]
private_packages = ["@acme/*", "Acme.*", "acme/*"]   # globs, case-insensitive: never sent, never reported
ignore_advisories = [
  "GHSA-xxxx-xxxx-xxxx",                                # OSV / GHSA / CVE id; aliases match
  { id = "CVE-2024-0000", until = "2026-12-31", reason = "code path not reachable" },
]
```

- `private_packages`: internal packages stay on the machine. `DEPENDENCY_UNPINNED` (offline) still applies.
- `ignore_advisories`: the advisory is dropped from the finding; a package with only ignored advisories is not
  reported. After `until` the advisory is reported again and a note says the ignore expired. Bad entries print
  a warning and are skipped.

## GitHub Action

`deps: "true"` adds the focus in CI (network allowed there). See [../github-action.md](../github-action.md).

## Suppression and baseline

- `vetgate-ignore: DEPENDENCY_VULNERABLE (reason)` works in files with comments: csproj / props / packages.config
  (`<!-- ... -->`; note XML comments cannot contain `--`), `yarn.lock`, `pnpm-lock.yaml`, `requirements*.txt`,
  `pyproject.toml` (`#`). JSON lockfiles have no comments: use the baseline or `disable` in `.vetgate.toml`.
- Baseline fingerprints use the finding line. Lockfile key lines (`"node_modules/x": {`, yarn headers) do not
  contain the version, so a baselined package stays hidden after a version bump that is still vulnerable.

## Possible follow-ups

- Registry-existence checks (slopsquatting: a dependency name that does not exist on the registry). Not done.
- CVSS vector scoring for advisories without a severity label.
