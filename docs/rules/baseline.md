# Baseline: rules every language pack must have

Use this as the checklist when adding a language. Keep the same rule id and severity, adapted to the language's APIs.
Ecosystem-only rules (ASYNC_VOID, PROTOTYPE_POLLUTION, LDAP_INJ, XPATH_INJ...) stay in their own pack.

## Security
- [ ] SQL_INJ — user input concatenated into SQL
- [ ] CMD_INJ — user input in shell/process execution
- [ ] CODE_INJECTION — eval / dynamic compilation of user input
- [ ] NOSQL_INJ — request data as Mongo-style filter or `$where`
- [ ] PATH_TRAVERSAL — user input in file paths
- [ ] SSRF — user-controlled URL in HTTP client
- [ ] OPEN_REDIRECT — user-controlled redirect target
- [ ] XSS_RAW_HTML — unescaped user input in HTML output
- [ ] INSECURE_DESERIALIZATION — unsafe deserializers on untrusted data
- [ ] XXE — XML parser with external entities enabled
- [ ] REGEX_INJECTION — user input compiled as regex
- [ ] HARDCODED_SECRET — keys, tokens, connection strings in code
- [ ] WEAK_CRYPTO — MD5/SHA1/DES for security purposes; ECB, constant IV, truncated GCM tag, RSA/DSA under 2048 bits, RSA PKCS#1 v1.5 encryption padding
- [ ] INSECURE_RANDOM — non-crypto random for tokens/ids
- [ ] CERT_VALIDATION_DISABLED — TLS verification turned off
- [ ] JWT_VALIDATION_DISABLED — `none` alg / signature not checked
- [ ] CORS_PERMISSIVE — `*` or reflected origin with credentials
- [ ] INSECURE_COOKIE — secure/httponly false (medium) or missing (low); SameSite=None, leading-dot domain, long-lived session cookie (low)
- [ ] CSRF_MISSING — state-changing action / route / form with no CSRF token and no project-wide protection (low; medium for `'*'` exclusions and for an action next to validated siblings)
- [ ] SECURITY_HEADER_MISSING / SECURITY_HEADER_DISABLED (low) — no X-Frame-Options / HSTS anywhere in the project, or helmet / headers explicitly switched off (C# and Node)
- [ ] LOG_SENSITIVE_DATA — passwords/tokens written to logs
- [ ] EXCEPTION_DETAILS_IN_RESPONSE — stack traces returned to client
- [ ] ENDPOINT_NO_AUTH (low) — state-changing endpoint without auth
- [ ] PAID_API_UNBOUNDED — paid API call in loop/without limit
- [ ] CLIENT_TRUSTED_PRICE — checkout / order handler sends a client price / amount / total to a payment provider
  (high) or persists it (medium / low) without reloading it from the catalog
- [ ] PAYMENT_WEBHOOK_UNVERIFIED — payment webhook marks an order paid with no signature check and no provider
  fetch (high; medium when the fetch comes after the write)
- [ ] COUPON_REUSE_RACE — coupon read, checked and updated in separate statements with no transaction / lock /
  conditional update (medium; low for a multi-use coupon with no per-user check)
  The three payment rules share one engine (`vetgate/payments.py`); a new pack only adds a units adapter.
  See docs/rules/payments.md.
- [ ] AUTH_BYPASS_PATTERN — access check stubbed to `return true` (high); auth skipped behind a dev-environment test
  or skip switch (medium)
- [ ] BROAD_CATCH_SILENT_RETURN — catch-all in an access check returning true / an allow value (medium: fails open)
- [ ] LLM_OUTPUT_TO_SINK — LLM response becomes eval / shell / SQL text (medium) or raw HTML (low)
  The agent-shortcut rules share one engine (`vetgate/agentic.py`); a new pack adds its node types there.
  See docs/rules/agentic.md.

## Debug / quality / practices (low)
- [ ] DEBUG_CONSOLE_OUTPUT — leftover debug prints
- [ ] SECURITY_BYPASS_TODO — TODO/FIXME next to disabled security
- [ ] TEST_STUB_LEAK — fake auth / test users in production code
- [ ] EMPTY_CATCH_BLOCK — swallowed exceptions
- [ ] BROAD_CATCH_SILENT_RETURN — catch-all in a check / validate / guard function that returns true / an allow value / the input (practices)
- [ ] NOT_IMPLEMENTED_STUB — NotImplementedException / "not implemented" throw / TODO-only function (quality)
- [ ] GATE_BYPASS — ts-ignore, bare eslint-disable / pragma / phpcs, vetgate-ignore, `--no-verify` (practices)
- [ ] TEST_WEAKENED — skipped / focused / always-true / empty tests, test files only (practices)
- [ ] ASYNC_NO_TRY_CATCH — async handler without error handling
- [ ] FIRE_AND_FORGET — unawaited async call
- [ ] SYNC_IO_IN_HANDLER — blocking IO inside request handler
- [ ] SELF_RECURSION — unbounded self recursion
- [ ] OVERLONG_METHOD — function body over `overlong_method_lines` (80) lines (line count only)
- [ ] DEEP_NESTING — control flow nested deeper than `max_nesting_depth` (4) levels in a function (quality)
- [ ] HIGH_COMPLEXITY — cyclomatic complexity over `max_cyclomatic_complexity` (15) in a function (quality)

Default thresholds: `vetgate/thresholds.py` (one module for every pack; docs must quote the same values).

## Performance (low, `--focus performance`)
- [ ] NESTED_LOOP_SAME_COLLECTION — loop inside a loop over the same collection (O(n^2))
- [ ] QUERY_IN_LOOP — DB / ORM / HTTP call per loop item (N+1)
- [ ] LOOP_INVARIANT_WORK — per-iteration work that can be hoisted (regex build, count() in condition, C# string +=)
- [ ] LINEAR_LOOKUP_IN_LOOP — Contains / includes / in_array on a list inside a loop
See docs/rules/performance.md (C#, Node and PHP done).

## Markup (HTML/JSX/Vue/Svelte)
- [ ] SCRIPT_NO_SRI, IMG_NO_ALT, CLICK_NO_KEYBOARD

## Repo-level (all languages, automatic)
DUPLICATE_HELPER, HELPER_GRAB_BAG, UNUSED_HELPER, REINVENTED_STDLIB (quality, full scans)
ENV_FILE_NOT_GITIGNORED (high with secrets / medium), ENV_GITIGNORE_GAP (low) (security, full scans; `--diff` and
pre-commit check only the changed files)
DEPENDENCY_UNPINNED (low, security, offline) and DEPENDENCY_VULNERABLE (opt-in `deps` focus, OSV.dev, never in
hooks or `all`) on manifests / lockfiles of NuGet, npm, Composer and PyPI; see docs/rules/deps.md

## Config / env / container files (language-agnostic `config` pack)
CONFIG_HARDCODED_SECRET, DOCKER_RUNS_AS_ROOT, DOCKER_CURL_PIPE_SH, DOCKER_PRIVILEGED, DOCKER_DB_PORT_EXPOSED,
DOCKER_IMAGE_LATEST, DOCKER_ADD_REMOTE_URL, WEBSERVER_* (Apache / nginx / IIS configs). A new language pack does not reimplement these; see docs/rules/config.md.

## Done checklist for a new pack
- [ ] Every rule above implemented or listed as a gap in `docs/rules/<lang>.md`
- [ ] Fixtures with positive and negative cases (`FIXTURE-RULES` / `EXPECT`)
- [ ] `pytest` and `run_fixtures.py` green, 0 medium+ on the configured false-positive targets
- [ ] Calibrated on 1 clean real project (0 medium+) and 1 vulnerable one

## Status
PHP still missing: ASYNC_NO_TRY_CATCH, FIRE_AND_FORGET, SYNC_IO_IN_HANDLER (see docs/rules/php.md).
DB (SQL schema): own rule set, not the code baseline (no taint), incl. DB_COUPON_NO_UNIQUE; see docs/rules/db.md.
