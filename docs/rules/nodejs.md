# Node.js / TypeScript and HTML rules

Taint sources: `req/request/ctx` `.query .body .params .headers .cookies ...` in Express / Fastify / Koa handlers,
Next.js route handlers, NestJS `@Body/@Query/@Param`, and `location.*` / `URLSearchParams` in the browser.
Propagation: locals, destructuring, template strings, string builders, same-file helpers. Guards
(`isAllowed*`, `validate*`, allowlists, `path.basename`, coercion with `Number/String/parseInt`) stop propagation.

| Rule | Severity | Fires on |
|---|---|---|
| CMD_INJ | high / low | `exec/execSync/spawn(shell:true)` with request data (low: dynamic but untainted) |
| CODE_INJECTION | high / low | `eval`, `new Function`, `vm.run*`, string `setTimeout` |
| SQL_INJ | high / low | string-built SQL in `query/raw/execute` (tagged templates and placeholders are safe) |
| NOSQL_INJ | high | request objects passed to Mongo/Mongoose filters (Mongo files only) |
| PATH_TRAVERSAL | high | request data in `fs.*`, `sendFile`, `path.join` without basename/guard |
| SSRF | high | request data controls the start (scheme/host) of a fetch/axios/http URL |
| OPEN_REDIRECT | medium | request data controls the start of a redirect URL |
| XSS_RAW_HTML | high / low | `res.send` of HTML, `innerHTML`, `document.write`, `dangerouslySetInnerHTML` |
| PROTOTYPE_POLLUTION | medium | request keys used in `obj[key] = ...` / deep merge |
| HARDCODED_SECRET | medium | secret-looking literals assigned to secret-named keys |
| WEAK_CRYPTO, INSECURE_RANDOM | medium | md5/sha1/des; `Math.random` for tokens/keys |
| LOG_SENSITIVE_DATA | medium | tokens/passwords in log calls |
| CORS_PERMISSIVE, JWT_VALIDATION_DISABLED, CERT_VALIDATION_DISABLED, INSECURE_COOKIE | medium | config switches |
| EXCEPTION_DETAILS_IN_RESPONSE | medium / low | `err.stack` (medium) or `err.message` (low) sent to the client |
| PAID_API_UNBOUNDED | medium | paid API (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) in a loop, `.map`, `setInterval` or deps-less `useEffect`, with no rate limit / cache / cap in the file |
| SCRIPT_NO_SRI | low / medium | external `<script src>` / stylesheet without `integrity=` (medium over `http://`) |
| IMG_NO_ALT | low | `<img>` without `alt` (use `alt=""` for decorative images) |
| CLICK_NO_KEYBOARD | low | click handler on `div/span/li/...` with no key handler or tabindex |
| SELF_RECURSION | low | a function that calls itself (stack overflow on deep input) |
| DEBUG_CONSOLE_OUTPUT, SECURITY_BYPASS_TODO, EMPTY_CATCH_BLOCK, SYNC_IO_IN_HANDLER, PROMISE_WITHOUT_CATCH, PROCESS_EXIT_IN_HANDLER, DEPRECATED_BUFFER_CTOR, ASYNC_PROMISE_EXECUTOR | low | debug / quality / practices |

Markup rules run on `.html .htm .vue .svelte`, `.jsx/.tsx` and Razor `.cshtml/.razor`.
Skipped: `.min.js`, `.d.ts`, bundles and files with lines over 3000 characters.
