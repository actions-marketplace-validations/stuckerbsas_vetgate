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
- [ ] WEAK_CRYPTO — MD5/SHA1/DES for security purposes
- [ ] INSECURE_RANDOM — non-crypto random for tokens/ids
- [ ] CERT_VALIDATION_DISABLED — TLS verification turned off
- [ ] JWT_VALIDATION_DISABLED — `none` alg / signature not checked
- [ ] CORS_PERMISSIVE — `*` or reflected origin with credentials
- [ ] INSECURE_COOKIE — secure/httponly false (medium) or missing (low)
- [ ] LOG_SENSITIVE_DATA — passwords/tokens written to logs
- [ ] EXCEPTION_DETAILS_IN_RESPONSE — stack traces returned to client
- [ ] ENDPOINT_NO_AUTH (low) — state-changing endpoint without auth
- [ ] PAID_API_UNBOUNDED — paid API call in loop/without limit

## Debug / quality / practices (low)
- [ ] DEBUG_CONSOLE_OUTPUT — leftover debug prints
- [ ] SECURITY_BYPASS_TODO — TODO/FIXME next to disabled security
- [ ] TEST_STUB_LEAK — fake auth / test users in production code
- [ ] EMPTY_CATCH_BLOCK — swallowed exceptions
- [ ] ASYNC_NO_TRY_CATCH — async handler without error handling
- [ ] FIRE_AND_FORGET — unawaited async call
- [ ] SYNC_IO_IN_HANDLER — blocking IO inside request handler
- [ ] SELF_RECURSION — unbounded self recursion
- [ ] OVERLONG_METHOD — method over size limit

## Performance (low, `--focus performance`)
- [ ] DEEP_NESTING — control flow nested deeper than 4 levels in a function
- [ ] HIGH_COMPLEXITY — cyclomatic complexity over 15 in a function
- [ ] NESTED_LOOP_SAME_COLLECTION — loop inside a loop over the same collection (O(n^2))
- [ ] QUERY_IN_LOOP — DB / ORM / HTTP call per loop item (N+1)
- [ ] LOOP_INVARIANT_WORK — per-iteration work that can be hoisted (regex build, count() in condition, C# string +=)
- [ ] LINEAR_LOOKUP_IN_LOOP — Contains / includes / in_array on a list inside a loop
See docs/rules/performance.md (C#, Node and PHP done).

## Markup (HTML/JSX/Vue/Svelte)
- [ ] SCRIPT_NO_SRI, IMG_NO_ALT, CLICK_NO_KEYBOARD

## Repo-level (all languages, automatic)
DUPLICATE_HELPER, HELPER_GRAB_BAG, UNUSED_HELPER, REINVENTED_STDLIB

## Done checklist for a new pack
- [ ] Every rule above implemented or listed as a gap in `docs/rules/<lang>.md`
- [ ] Fixtures with positive and negative cases (`FIXTURE-RULES` / `EXPECT`)
- [ ] `pytest` and `run_fixtures.py` green, KryossApi 0 medium+
- [ ] Calibrated on 1 clean real project (0 medium+) and 1 vulnerable one

## Status
PHP still missing: REGEX_INJECTION, ASYNC_NO_TRY_CATCH, FIRE_AND_FORGET, SYNC_IO_IN_HANDLER (see docs/rules/php.md).
DB (SQL schema): own rule set, not the code baseline (no taint); see docs/rules/db.md.
