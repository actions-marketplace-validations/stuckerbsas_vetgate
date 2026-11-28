# Changelog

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
