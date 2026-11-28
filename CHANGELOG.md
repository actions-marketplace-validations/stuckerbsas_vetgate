# Changelog

## 0.4.0
- Node.js / TypeScript pack (`.js .mjs .cjs .jsx .ts .mts .cts .tsx`): 18 security rules with request-data
  taint (Express, Fastify, Koa, Next.js, NestJS) plus debug / quality / practices rules. See docs/rules/nodejs.md.
- `PAID_API_UNBOUNDED` (medium): paid API calls (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) inside
  loops, `.map/.forEach`, `setInterval` or `useEffect` without deps, in files with no rate limit / cache / cap.
- `SELF_RECURSION` (quality, low): functions that call themselves.
- HTML / Vue / Svelte pack, plus markup checks in JSX/TSX and Razor: `IMG_NO_ALT`, `CLICK_NO_KEYBOARD`
  (practices, low) and `SCRIPT_NO_SRI` (external script/stylesheet without `integrity=`; medium over http).

## 0.3.3
- Case-log snippets drop whole PEM key blocks and unquoted high-entropy lines (fail closed).
- CLAUDE.md project guide for coding agents.

## 0.3.2
- Security hardening of the local case log: the hook prints findings before logging and logging can never
  break it; no code snippet is stored for secret-related rules or config files; snippets are redacted
  (tokens, keys, passwords, JWTs); the log file is owner-only where supported; corrupt log lines are skipped.

## 0.3.1
- `SQL_INJ` follows SQL text across same-file helpers: built in one method (or returned by a helper) and
  executed raw in another.
- Feedback loop: the post-edit hook keeps a local log (`~/.vetgate/findings.jsonl`, disable with
  `VETGATE_NO_LOG=1`). `vetgate feedback` labels each case as fixed (likely true positive) or suppressed
  (likely false positive); `--export cases.jsonl` writes a local training dataset.
- `vetgate report FILE:LINE` prepares a GitHub issue (false positive / missed issue) for you to review;
  nothing is sent automatically. Issue templates added.

## 0.3.0
- Same-file helper flow: request data is followed into private/static helpers of the same file (sinks inside
  the helper are reported) and back out of helpers that return it. Still no cross-file analysis.
- New `razor` pack (`.cshtml`, `.razor`): `XSS_RAW_HTML` for `Html.Raw` / `MarkupString`; high when the value
  comes from the request, low (review) for model/view data. Localization, JSON-encoded and sanitized values
  are ignored.
- New `dotnetconfig` pack (`appsettings*.json`, `web.config`, `app.config`): `HARDCODED_SECRET` for
  connection-string passwords, storage/service-bus account keys, provider tokens and sensitive keys.
  Placeholders, `${ENV}`, Key Vault references and empty values are ignored; `*.Development.json` and local
  databases are low.
- `vetgate-ignore` also works in Razor (`@* ... *@`) and XML (`<!-- ... -->`) comments.

## 0.2.0
- C# security: `LDAP_INJ`, `XPATH_INJ`, `REGEX_INJECTION`, `INSECURE_COOKIE`, `LOG_SENSITIVE_DATA`,
  `JWT_HTTPS_METADATA_DISABLED`, `EXCEPTION_DETAILS_IN_RESPONSE` (22 security rules total).
  The exception rule follows the catch variable under any name and locals copied from it; returning the
  stack trace / whole exception is medium, `.Message` only is low.
- C# practices: `STRING_CONCAT_IN_LOOP`, `DISPOSABLE_NOT_DISPOSED`, `COUNT_INSTEAD_OF_ANY`, `GC_COLLECT`,
  `FIRE_AND_FORGET_TASK`, `DEV_EXCEPTION_PAGE_UNGUARDED`.
- Calibrated against eShop, nopCommerce, Bitwarden server and Jellyfin.

## 0.1.0
- First public beta: C# security/debug/quality/practices focuses, diff mode, SARIF/compact output,
  inline suppressions, `vetgate-hook` for Claude Code.
