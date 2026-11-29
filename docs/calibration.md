# External calibration (public repositories)

Run: `vetgate <repo> --focus all,deps --min-severity low --no-baseline --no-config` on shallow clones (code never
executed). Medium+ findings (non-deps) were all read and classified; low findings were sampled (~10 per rule,
spread across repos). Verdicts: **TP** (the issue is there), **benign** (the rule's claim is correct but harmless:
dev compose, sample keys, test env), **FP** (the claim is wrong). Precision = (TP + benign) / sample.

| Repository | Commit | Files scanned | Kind |
|---|---|---|---|
| nopSolutions/nopCommerce | bd289c4f | 4,752 (276 fewer after the vendored skip) | C# shop |
| dotnet/eShop | 3c6e531a | 565 | C# shop |
| stripe-samples/accept-a-payment | a4359162 | 344 | multi-language payments / webhooks |
| documenso/documenso | 3cfdf7f7 | 2,373 | Node + PostgreSQL migrations + Docker + Stripe |
| Sylius/Sylius | 7a0a593e | 3,759 | PHP shop |
| woocommerce/woocommerce | 91fa08f9 | 7,051 (124 fewer after the vendored skip) | PHP + JS shop, payment gateways |
| juice-shop/juice-shop | bbcf2697 | 521 | intentionally vulnerable (Node) |
| digininja/DVWA | 502ac150 | 185 | intentionally vulnerable (PHP) |
| appsecco/dvcsharp-api | 76c1de3c | 22 | intentionally vulnerable (.NET) |
| OWASP/WebGoat.NET | e9603b9d | 159 | intentionally vulnerable (.NET) |

## Medium+ (all findings read, deps sampled)

| Rule | TP | benign | FP | n | precision before | after fixes |
|---|---|---|---|---|---|---|
| HARDCODED_SECRET | 0 | 1 | 67 | 68 | 1% | 100% (public search key + 2 new TPs) |
| SQL_INJ | 16 | 1 | 3 | 20 | 85% | 100% (+31 new TPs) |
| PATH_TRAVERSAL | 8 | 0 | 3 | 11 | 72% | 80% |
| CMD_INJ | 6 | 0 | 2 | 8 | 75% | 75% |
| INSECURE_DESERIALIZATION | 3 | 0 | 2 | 5 | 60% | 100% |
| SSRF | 2 | 0 | 1 | 3 | 66% | 100% |
| OPEN_REDIRECT | 5 | 0 | 1 | 6 | 83% | 100% |
| INSECURE_RANDOM | 2 | 2 | 2 | 6 | 66% | 100% |
| INSECURE_COOKIE | 2 | 0 | 2 | 4 | 50% | 66% (vendored elFinder skipped) |
| LOG_SENSITIVE_DATA | 3 | 0 | 1 | 4 | 75% | 75% |
| COUPON_REUSE_RACE | 1 | 0 | 1 | 2 | 50% | 100% |
| WEAK_CRYPTO, NOSQL_INJ, XPATH_INJ, XSS_RAW_HTML, CORS_PERMISSIVE, PAID_API_UNBOUNDED, JWT_HTTPS_METADATA_DISABLED | 17 | 3 | 0 | 20 | 100% | 100% |
| CONFIG_HARDCODED_SECRET | 2 | 7 | 3 | 12 | 75% | 100% (+3 committed passphrases) |
| DOCKER_RUNS_AS_ROOT, DOCKER_DB_PORT_EXPOSED, ENV_FILE_NOT_GITIGNORED | 6 | 9 | 0 | 15 | 100% | 100% |
| DB_RLS_MISSING | 0 | 12 | 3 | 15 | 80% | no medium left (1 low summary, see below) |
| DB_PLAINTEXT_SENSITIVE_COLUMN | 3 | 0 | 2 | 5 | 60% | no medium left (all 5 are `password`: low) |
| DEPENDENCY_VULNERABLE (sample) | 18 | 0 | 0 | 18 | 100% | 100% |

Security medium+ overall: 45% before, 93% after (112 classified findings; 95% of 111 after the follow-up below,
which drops the vendored elFinder cookie false positive). The fixes removed 85 false positives
and added 36 medium+ findings, all read: 33 true positives (WebGoat.NET ADO.NET adapters / commands, juice-shop login
SQLi and its 5 snippet copies, dvcsharp-api `FromSql`, juice-shop PEM and HMAC keys) and 3 benign committed
`JWT_PASSPHRASE` values. Actionable (TP only) is lower for config, docker and db rules: most of their correct
findings are dev / test files (`DB_RLS_MISSING` 0 of 15 actionable).

## Follow-up: approved calibration decisions

Same 10 repositories, `--focus all --min-severity low` (no deps), before -> after:

- **DB_RLS_MISSING**: medium only when the schema already uses RLS on some table (any `ENABLE ROW LEVEL
  SECURITY` / `CREATE POLICY` / SQL Server security policy, dynamic loops included) and the migration does not
  document the decision. A schema with no RLS anywhere gets one low finding (first tenant table, count of the
  others) recommending RLS. documenso: 15 medium -> 1 low. `customer_id` stays a tenant column.
- **DB_PLAINTEXT_SENSITIVE_COLUMN**: a column named exactly `password` / `passwd` / `pwd` is low (frameworks keep
  the hash there); card / SSN names and `*_plain` / `*_raw` passwords stay medium. 5 medium -> 0 (low 12 -> 17).
  This also moves 3 true positives to low (DVWA and WebGoat.NET `users.password`, documenso's document password).
- **C# ASYNC_NO_TRY_CATCH**: entry points only (controller actions, `[Http*]` / `[Function]`, minimal-API handlers,
  `override ExecuteAsync`, event handlers). 4,845 -> 1,285 low (nopCommerce 4,647 -> 1,245, eShop 198 -> 38);
  8 new minimal-API lambda handlers in eShop / accept-a-payment.
- **Vendored code skipped** below a scanned directory (`wwwroot/lib`, `wwwroot/lib_npm`, `lib/packages`, `vendor`,
  `third_party`, `thirdparty`, `*.min.js`, `*.bundle.js`): 400 files and 858 findings fewer (857 low, 1 medium:
  the elFinder INSECURE_COOKIE false positive).
- Totals: 12,723 -> 8,291 findings; medium+ 165 -> 144 (the 21 removed: 15 RLS, 5 `password` columns, 1 vendored
  cookie). No other finding changed. Dev / test files (dev compose, example `.env`, example certificates) keep
  their severities.

## Low (sampled)

| Focus | n | precision | noisiest rules (precision) |
|---|---|---|---|
| security | 69 | 86% -> 88% | COUPON_REUSE_RACE low (0/2, fixed), ENDPOINT_NO_AUTH (mostly benign) |
| config / docker | 30 | 83% -> 100% | ENV_FILE_NOT_GITIGNORED (git symlink stubs, fixed) |
| db | 31 | 80% | DB_FK_NO_INDEX 60% (MySQL / InnoDB indexes FKs itself) |
| debug | 30 | 73% | SECURITY_BYPASS_TODO 50%, TEST_STUB_LEAK 70% |
| quality | 120 | 84% -> 87% | SELF_RECURSION 65% (overloads, fixed), REINVENTED_STDLIB 60%, ASYNC_NO_TRY_CATCH 60% (sample taken before the C# rule was narrowed to entry points; not re-sampled) |
| practices | 70 | 92% | HTTPCLIENT_PER_CALL 66% (n=3) |
| performance | 44 | 86% | NESTED_LOOP_SAME_COLLECTION 37% (loops inside callbacks) |
| deps | 5 | 100% | yarn / pnpm dev-vs-prod label is name-based (severity can be inflated) |

## Fixes from this run

- `sk-` key pattern (Node, C#): left boundary and a digit required (`woocommerce-task-...`, `mask-recipient-...`).
- PHP / Node secret literals: CSS / test selectors (`'[data-test-password]'`, `#login-password`) are not secrets.
- CONFIG_HARDCODED_SECRET: key-file paths (`%kernel.project_dir%/config/jwt/private.pem`, `*.key`) skipped;
  `passphrase` keys are now sensitive.
- C# SSRF: `GetAsync` on a receiver created as `new XService()` (SDK resource by id) is not an HTTP call, unless the
  argument is URL-named.
- C# INSECURE_DESERIALIZATION: a BinaryFormatter used only to `Serialize` is not reported.
- C# SQL_INJ: concatenating a same-file helper that returns only string literals is constant; EF `FromSql(string)`
  is a raw sink (EF Core <= 2) unless the file uses `FormattableString`; ADO.NET `new *Command(sql, ...)` /
  `new *DataAdapter(sql, ...)` constructors are sinks (WebGoat.NET had 0 SQL_INJ before).
- PHP: Symfony `$request->attributes->get('_...')` (routing config) is not request input; INSECURE_RANDOM judges
  `shuffle($x)` by `$x` (a character pool such as `$chars` still uses the function name) and ignores
  `$...Key = array_rand(...)`.
- Node taint: `a || b`, `a ?? b`, `a && b` keep the operand's taint; `[literals].includes(x) ? x : 'd'` is clean;
  `crypto.createHmac(alg, '<literal>')` is a hardcoded secret; PEM keys with `\r\n` escapes are detected.
- COUPON_REUSE_RACE: bare "redeem" no longer marks a lookup as a coupon (reward points); per-customer limit checks
  count as a per-user guard.
- SELF_RECURSION (C#): same-arity overloads and cast arguments (`Equals(obj as T)`) are not recursion.
- ENV_FILE_NOT_GITIGNORED: symlinks and git symlink stubs (`../.env`) are skipped.

## Rules with no data

No finding in any of the 10 repositories (precision unknown): CERT_VALIDATION_DISABLED, JWT_VALIDATION_DISABLED,
LDAP_INJ, REGEX_INJECTION, PROTOTYPE_POLLUTION, PAYMENT_WEBHOOK_UNVERIFIED, DB_COUPON_NO_UNIQUE,
DB_EXCESSIVE_GRANT, DB_LIST_IN_COLUMN, DB_REPEATED_COLUMNS, DOCKER_ADD_REMOTE_URL, DOCKER_CURL_PIPE_SH,
DOCKER_PRIVILEGED, DEPENDENCY_UNPINNED, FIRE_AND_FORGET_TASK, SYNC_IO_IN_HANDLER, PROCESS_EXIT_IN_HANDLER,
THREAD_SLEEP_IN_ASYNC, THROW_EX_RESETS_STACK, GC_COLLECT, COUNT_INSTEAD_OF_ANY. PAYMENT_WEBHOOK_UNVERIFIED: 0 is
correct here (every accept-a-payment webhook calls `constructEvent`). DEPENDENCY_UNPINNED: every open range had a
lockfile.

## Known misses on the vulnerable apps

- DVWA file inclusion (`include($file)` with `$file` set in another file): cross-file, out of scope.
- DVWA sqli medium: `mysqli_real_escape_string` then used unquoted (`WHERE id = $id`); escaping kills taint.
- juice-shop MD5 password hashing through `security.hash()` (helper in another file); XXE via libxml options in a
  shared lib.
- DVWA `impossible.php` is_numeric octet check and the upload extension comparison are not recognised as guards
  (2 + 2 high FPs remain; guard recognition is function-wide by design).
