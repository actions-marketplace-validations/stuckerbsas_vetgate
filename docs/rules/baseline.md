# Base rules every language must have

Each language pack implements these rules, adapted to its own APIs.
Rules that only make sense in one ecosystem (ASYNC_VOID, PROTOTYPE_POLLUTION, new Buffer...) stay specific to that pack.

## Security
SQL_INJ, CMD_INJ, CODE_INJECTION, NOSQL_INJ, PATH_TRAVERSAL, SSRF, OPEN_REDIRECT, XSS_RAW_HTML,
INSECURE_DESERIALIZATION, XXE, REGEX_INJECTION, HARDCODED_SECRET, WEAK_CRYPTO, INSECURE_RANDOM,
CERT_VALIDATION_DISABLED, JWT_VALIDATION_DISABLED, CORS_PERMISSIVE, INSECURE_COOKIE, LOG_SENSITIVE_DATA,
EXCEPTION_DETAILS_IN_RESPONSE, ENDPOINT_NO_AUTH (low), PAID_API_UNBOUNDED, SCRIPT_NO_SRI (markup)

## Debug / quality / practices (low)
DEBUG_CONSOLE_OUTPUT, SECURITY_BYPASS_TODO, TEST_STUB_LEAK, EMPTY_CATCH_BLOCK, ASYNC_NO_TRY_CATCH,
SELF_RECURSION, OVERLONG_METHOD, FIRE_AND_FORGET (unawaited async), SYNC_IO_IN_HANDLER, IMG_NO_ALT,
CLICK_NO_KEYBOARD (markup)

## Gaps closed in 0.5.0
| Missing in | Rules |
|---|---|
| Node.js | ENDPOINT_NO_AUTH, INSECURE_DESERIALIZATION (node-serialize, js-yaml load), XXE (libxmljs noent), REGEX_INJECTION (new RegExp(req...)), TEST_STUB_LEAK, ASYNC_NO_TRY_CATCH, OVERLONG_METHOD |
| C# | CODE_INJECTION (CSharpScript.EvaluateAsync, dynamic compilation), NOSQL_INJ (MongoDB filters built from strings), SYNC_IO_IN_HANDLER (File.ReadAllText in controllers) |

Not in the base set because they are ecosystem-specific: LDAP_INJ and XPATH_INJ (C#), PROTOTYPE_POLLUTION (JS), and the .NET and Node runtime practice rules.

PHP pack, not yet implemented: NOSQL_INJ, REGEX_INJECTION, JWT_VALIDATION_DISABLED, CORS_PERMISSIVE, INSECURE_COOKIE, ENDPOINT_NO_AUTH, SECURITY_BYPASS_TODO, TEST_STUB_LEAK, ASYNC_NO_TRY_CATCH, FIRE_AND_FORGET, SYNC_IO_IN_HANDLER (see docs/rules/php.md).

New packs (Python...) start from this list.
