# Config, env and container files (`config` pack)

One language-agnostic engine for every stack's configuration. Files are matched by name, not extension:

- .NET: `appsettings*.json`, `web.config` / `app.config` / `*.exe.config`, `local.settings.json`, `secrets.json`,
  any other `*.config` (e.g. `nuget.config`)
- env files: `.env`, `.env.*`, `*.env`
- containers: `Dockerfile`, `Dockerfile.*`, `*.Dockerfile`, `Containerfile`, `docker-compose*.yml|yaml`,
  `compose*.yml|yaml`
- Spring and friends: `application*.yml|yaml|properties`, `bootstrap*.yml`
- `config/`, `configs/` or `conf/` folders: `*.json`, `*.yml`, `*.yaml` (not package.json / tsconfig*.json)

Findings never carry the value. The case log stores no snippet for these files.

## Secrets

| Rule | Sev | Flags | Does not flag |
|---|---|---|---|
| `CONFIG_HARDCODED_SECRET` | high | known token formats (AWS `AKIA`/`ASIA`, GitHub `ghp_`/`github_pat_`, Slack `xox?-`, Stripe `sk_live_`/`rk_live_`, Google `AIza`, OpenAI/Anthropic `sk-`, SendGrid), PEM private keys with key material, Azure `AccountKey=` / `SharedAccessKey=`, JWTs (except `role: anon`) | `-----BEGIN FAKE ...`, a PEM header with no body, values containing `example` / `dummy` / `fake` |
| | medium | a literal under a password / secret / token / api-key / signing-key / client-secret key (8+ chars), `Password=` / `pwd=` in connection strings, `scheme://user:pass@host` URLs, Dockerfile `ENV` / `ARG` defaults with those names | empty values, placeholders (`changeme`, `<...>`, `${VAR}`, `${VAR:-}`, `%VAR%`, `{{x}}`, `#{x}#`, `__X__`, `xxx`, `your-...`, `example`, `dummy`, `***`), Key Vault / secret references (`@Microsoft.KeyVault(...)`, `secretref:`, `op://`, `arn:aws:...`), `UseDevelopmentStorage=true`, the Azurite `devstoreaccount1` key, keys ending in `_FILE`, `_PATH`, `_URL`, `_NAME`, `_ID`, `_TTL`, `_LENGTH`..., URLs, paths, numbers, booleans, connection strings without a password |
| | low | localhost / compose-service hosts (`localhost`, `127.0.0.1`, `(localdb)`, `db`, `postgres`...), dev defaults (`postgres`, `admin`, `root`, `password`...), publishable client keys (`VITE_`, `NEXT_PUBLIC_`, `REACT_APP_`, `anon key`, Google browser keys under those names), and any secret in a file that git ignores (untracked) | |

Example files (`.env.example`, `.env.sample`, `.env.template`, `*.dist`, `*.defaults`) report only known token formats.

`CONFIG_HARDCODED_SECRET` replaces the old `dotnetconfig` pack's `HARDCODED_SECRET` for appsettings / web.config
(`--lang dotnetconfig` still works as an alias). `HARDCODED_SECRET` remains the rule for secrets in source code.

## Docker / compose (security)

| Rule | Sev | Flags | Does not flag |
|---|---|---|---|
| `DOCKER_RUNS_AS_ROOT` | medium | final stage with no `USER` (reported on its `FROM`), or last `USER root` / `0` | a `USER` inherited from an earlier stage (`FROM base`), `nonroot` / `rootless` images, `FROM scratch`, earlier build stages |
| `DOCKER_CURL_PIPE_SH` | medium | `RUN curl ... \| sh`, `wget -qO- ... \| bash`, `sh -c "$(curl ...)"`, `bash <(curl ...)` (continuation lines joined) | download to a file + checksum, then run |
| `DOCKER_PRIVILEGED` | medium | compose `privileged: true` | `privileged: false` |
| `DOCKER_DB_PORT_EXPOSED` | medium | compose `ports:` publishing a DB / cache port on all interfaces: `"5432:5432"`, `6379:6379`, `"0.0.0.0:1433:1433"`, flow lists (PostgreSQL, SQL Server, MySQL, MongoDB, Redis, Elasticsearch, CouchDB, Memcached, Oracle, CockroachDB, Cassandra, InfluxDB, Neo4j, ArangoDB) | `127.0.0.1:` binds, `expose:`, container-only ports (`- "3306"`), long-syntax `target:/published:` entries (not parsed) |
| `DOCKER_IMAGE_LATEST` | low | `FROM` / `image:` with no tag or `:latest` | digests (`@sha256:`), version tags, `${VAR}` images, stage aliases, `scratch`, compose services that also have `build:` |
| `DOCKER_ADD_REMOTE_URL` | low | `ADD https://...` | `ADD --checksum=...`, local paths |

Secrets in Dockerfile `ENV` / `ARG` and compose `environment:` (map or `- KEY=value` list) are `CONFIG_HARDCODED_SECRET`.

## Env / secret files in git (repo-level, security)

File-presence checks, so they run from the CLI only: on a full scan every file below the targets
(skipping `node_modules`, `bin`, `obj`, `dist`, agent worktrees..., and test folders unless `--include-tests`),
with `--diff` / `--files-from` (pre-commit) only the listed files. Never from the edit hook.

| Rule | Sev | Flags | Does not flag |
|---|---|---|---|
| `ENV_FILE_NOT_GITIGNORED` | high / low | `.env`, `.env.local`, `.env.*.local`, `.env.development/production/staging/test/...`, `local.settings.json`, `secrets.json`, `*.pfx` / `*.p12`, `id_rsa` / `id_ed25519`..., `*.pem` / `*.key` holding a private key, `appsettings.*Development*.json` with secrets: committed to git ("committed to git") or not ignored. High when the file contains a medium+ secret, low otherwise (e.g. a committed Vite `.env.production` with public defaults) | files git ignores, `.env.example` / `.sample` / `.template`, empty files, `.pem` with only a certificate, `id_rsa.pub` |
| `ENV_GITIGNORE_GAP` | low | a `.gitignore` line that ignores `.env` while `.env.local` in that folder is not ignored (full scans only) | `.env*`, `.env.*`, `*.local` patterns |

Git state comes from `git ls-files --error-unmatch` (tracked) and `git check-ignore -q` (ignored), run read-only
and hardened against a hostile `.git/config` (`vetgate/gitsafe.py`: `core.fsmonitor=false`, no hooks, no filters /
external diff / textconv, no submodules, `GIT_CONFIG_NOSYSTEM=1`). git runs only in the repository that holds the
scan target: a nested repository inside it (a cloned third-party repo, a submodule) is answered by the parser.
Outside a git repository vetgate parses the `.gitignore` files itself (nested files, `!` negation, `dir/`, anchored
patterns, `**`, and no re-include inside an ignored folder).

Suppress with a comment in the file itself, e.g. `# vetgate-ignore: ENV_FILE_NOT_GITIGNORED` on line 1 of a
committed `.env.production` that only holds public defaults (the Vite / Next.js convention), or in `.gitignore`.

## web.config hardening

`web*.config` (`vetgate/languages/config/webconfig.py`, line-based):

| Rule | Sev | Flags | Does not flag |
|---|---|---|---|
| `INSECURE_COOKIE` | low / medium | `<httpCookies requireSSL="false">`, `<forms requireSSL="false">`, `httpOnlyCookies="false"`. Low in the base `web.config`, medium in `web.Release` / `Production` / `Staging` / `Live` transforms | `web.Debug` / `Development` / `Local` transforms, `"true"` values, commented lines |
| `SECURITY_HEADER_DISABLED` | low | `<add name="X-Frame-Options" value="ALLOWALL">` (or `ALLOW-FROM *`) in `customHeaders` | `DENY` / `SAMEORIGIN` |

## Known limits

- Line-based: a value split across lines (YAML block scalars, multi-line JSON strings) is not read, except PEM keys.
- `ports:` long syntax and `user:` overrides in compose are not parsed; `DOCKER_RUNS_AS_ROOT` reads the Dockerfile only.
- A secret value that looks like an ordinary word (no digits, under 8 chars) is not reported.
