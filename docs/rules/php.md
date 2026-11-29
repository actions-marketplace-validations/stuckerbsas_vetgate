# PHP rules

Files: `.php`, `.phtml`. `vendor/` is skipped. Blade templates (`.blade.php`) only get the `{!! !!}` XSS check.

## Taint model

- **Sources:** `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER['HTTP_*' | 'QUERY_STRING' |
  'REQUEST_URI' | 'PHP_SELF' | 'PATH_INFO']`, `file_get_contents('php://input')`, `getallheaders()`,
  Laravel `$request->input/query/get/all/post/cookie/header/json()`, `request('x')`, `Request::input()`,
  Symfony `$request->query|request|cookies|headers->get()`.
- **Propagation:** assignments in source order (a later clean assignment kills), `.`, `??`, ternaries,
  interpolated strings, heredocs, and string builders (`sprintf`, `implode`, `trim`, `base64_decode`, `json_decode`...).
- **Killed by:** `(int)`/`(float)`/`(bool)` casts, `intval`, `htmlspecialchars`, `escapeshellarg`, `basename`,
  `json_encode`, `str_replace('..', ...)`, functions named `sanitize*/escape*/validate*/clean*/quote*`, and
  variables passed to `in_array`/`is_numeric`/`ctype_*`/`preg_match`/`filter_var`/`check*`/`valid*` in the same
  function (function-wide for variables).
- **Validated superglobal reads:** `$_GET['id']` passed to one of those validators clears later reads of the same
  key (quote style ignored) only (1) in the same scope (function / method / closure; top-level script code is its
  own scope), (2) after the validator call in source order, and (3) inside the block that holds the validator.
  So a guard clause `if (!is_numeric($_GET['id'])) exit;` covers the rest of the function, and
  `if (preg_match(..., $_GET['f'])) { ... }` covers its branches; a validator in function A never covers
  function B, and a validator inside one branch does not cover a sibling branch or code after that branch.
  Not a dominance check: an `if` condition also covers its `else`, so `if (is_numeric($_GET['id'])) {} else { use }`
  is not flagged (fixture: `fixtures/php/validation_scope_test_fixture.php`).
- **Leading mode** (SSRF, OPEN_REDIRECT): only when request data controls the start of the URL. `$_SERVER`
  values (Host, Referer) do not count there.
- Scope: one function / method / closure, plus the top-level script. No cross-file or cross-function taint.

## Security

| Rule | Severity | Flags | Safe |
|---|---|---|---|
| SQL_INJ | high | `mysqli_query`, `pg_query`, `->query/exec/prepare` on a DB-like receiver, `DB::select/statement`, `*Raw()` with request data in the SQL text | bound parameters, `?`/`:name` |
| CMD_INJ | high | `exec/system/shell_exec/passthru/popen/proc_open/pcntl_exec`, backticks | `escapeshellarg()` |
| CODE_INJECTION | high / medium | `eval`/`assert` with request data (high), `create_function` (medium), `preg_replace` with `/e` (medium) | constant code |
| PATH_TRAVERSAL | high | `include/require*`, `file_get_contents/fopen/readfile/unlink/file_put_contents...`, `Storage::get/download`, `response()->download` | `basename()`, allow-list |
| SSRF | high | `curl_init`, `curl_setopt(CURLOPT_URL)`, `file_get_contents('http://' . $x)`, Guzzle/`Http::get` with request data leading | fixed scheme + host |
| OPEN_REDIRECT | medium | `header('Location: ' . $x)`, `redirect($x)`, `redirect()->to/away`, `Redirect::to`, `wp_redirect`, `new RedirectResponse` | relative paths, `wp_safe_redirect` |
| XSS_RAW_HTML | high | `echo`, `print`, `<?= ?>`, `printf`, `exit($x)`, Blade `{!! request(...) !!}` | `htmlspecialchars`, `e()`, `esc_html` |
| INSECURE_DESERIALIZATION | high | `unserialize()` of request data | `['allowed_classes' => false]`, `json_decode` |
| XXE | medium | `libxml_disable_entity_loader(false)`, `LIBXML_NOENT` | default flags |
| HARDCODED_SECRET | high | secret-named variables, properties, constants, array keys and `define()` with a literal; provider key formats; DB URIs with a password | `getenv()`, `env()`, placeholders; translation files |
| WEAK_CRYPTO | medium | `md5`/`sha1` of a password | `password_hash`; legacy checks inside `hash_equals` or stretching loops |
| INSECURE_RANDOM | medium | `rand/mt_rand/uniqid/lcg_value/str_shuffle` assigned to token/secret/nonce/salt names | `random_bytes`, `random_int` |
| CERT_VALIDATION_DISABLED | high | `CURLOPT_SSL_VERIFYPEER/HOST` false/0, `'verify_peer' => false`, Guzzle `'verify' => false` | inside an `if` on a verify/ssl/option/debug switch |
| LOG_SENSITIVE_DATA | medium | `error_log`, `syslog`, `Log::*`, `$logger->*` with password/token/secret variables | ids, counts |
| EXCEPTION_DETAILS_IN_RESPONSE | medium | `getTraceAsString()/getTrace()` echoed, printed or returned in `response()->json` | logged only |
| PAID_API_UNBOUNDED | medium | paid API URL or OpenAI/Anthropic SDK chain inside a loop or `array_map` callback | file with rate limit / cache / cap |
| NOSQL_INJ | high / medium | MongoDB files only: `find/findOne/updateOne/deleteMany/aggregate...` with a request array as the whole filter or tainted `$where` (high), or a request value as a filter field (medium) | `(string)` cast, constant filters |
| JWT_VALIDATION_DISABLED | high | firebase/php-jwt `JWT::decode(..., ['none'])`, `new Key($k, 'none')` | a real algorithm |
| CORS_PERMISSIVE | high | `Access-Control-Allow-Origin: *` or reflected `HTTP_ORIGIN` (`header()`, `->header/set/withHeader`) in a file that sends `Allow-Credentials: true`; `'allowed_origins' => ['*']` with `'supports_credentials' => true` | fixed origin, allow-list check around the header, no credentials |
| INSECURE_COOKIE | medium / low | low when secure or httponly is omitted (PHP defaults); medium: `setcookie/setrawcookie/session_set_cookie_params` with `secure` false (positional or options array), `httponly` false on session/auth cookies; `'secure'/'http_only' => false` in cookie/session config | flags true or omitted |
| ENDPOINT_NO_AUTH | low | `Route::post/put/patch/delete`, Slim `$app->post(...)`, Symfony `#[Route(methods: ['POST'])]`, top-level `REQUEST_METHOD === 'POST'` scripts, in a file with no auth/middleware/session/token hint | any auth hint in the file |

## Debug / quality (low)

`DEBUG_CONSOLE_OUTPUT` (`var_dump`, `print_r`/`var_export` without `true`, `dd`, `dump`), `EMPTY_CATCH_BLOCK`,
`SECURITY_BYPASS_TODO` (TODO/FIXME/HACK/XXX comments about auth, validation, csrf, tls, tokens...), `TEST_STUB_LEAK`
(credential-named variables, array keys, properties or constants set to placeholders like `changeme`, `dummy`, `test`),
`SELF_RECURSION`, `OVERLONG_METHOD` (`overlong_method_lines`, 80 lines; line count only), `OVERLONG_FILE`
(500 lines), `DEEP_NESTING` (`max_nesting_depth`, 4) and `HIGH_COMPLEXITY` (`max_cyclomatic_complexity`, 15);
defaults in `vetgate/thresholds.py`. The repo-level helper checks (`DUPLICATE_HELPER`, `HELPER_GRAB_BAG`,
`UNUSED_HELPER`, `REINVENTED_STDLIB`) also cover PHP. Loop rules: [performance.md](performance.md).

Not implemented yet for PHP: REGEX_INJECTION.

## Calibration

- monicahq/monica (Laravel): 0 medium+.
- WordPress/WordPress: 5 medium+, reviewed: `rand()` for a loopback nonce and for a fallback salt, the phpass
  `md5($salt . $password)` legacy scheme, a nonce-protected admin `include WP_PLUGIN_DIR . '/' . $plugin`, and one
  JSONP callback echo whose validation is in another file (known cross-file limit).
- digininja/DVWA (intentionally vulnerable): SQL_INJ, CMD_INJ, PATH_TRAVERSAL, OPEN_REDIRECT, WEAK_CRYPTO, INSECURE_COOKIE found.
