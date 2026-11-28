# vetgate: project guide for coding agents

## What this is

A fast, local, deterministic security and quality gate for code written or changed by LLM coding agents.
It is a pre-filter: cheap rules catch the obvious issues in milliseconds, and the agent (or a human) keeps
the reasoning about business logic. Every finding explains itself with `source` (where the data comes from),
`guard` (the missing control), `sink` (where it lands) and `reason` (why that is exploitable).

- Repo: https://github.com/stuckerbsas/vetgate (public, MIT). PyPI: `pip install vetgate`.
- Status: C# complete; Node.js / TypeScript and HTML added in 0.4.0 (unreleased until tagged). Next stack: PHP.

## Principles (do not break)

1. **Low noise beats coverage.** Medium/high findings must be close to 0 false positives on real code.
   Anything noisy goes to `low` (reported, never blocks).
2. **Single-file scope.** Taint is tracked per method/lambda and through private/static helpers *in the same
   file*. No cross-file or whole-program analysis, and no business logic, IDOR or tenant isolation.
3. **Every rule needs a fixture and a false-positive check.** Write the fixture first (vulnerable and safe
   cases side by side), then the rule, then `run_fixtures.py` must be all green, including 0 medium+ findings
   on the real-codebase targets.
4. **Isolation by language + focus.** Each language pack owns its parsing; focuses are `security`, `debug`,
   `quality` and `practices`.
5. **English only** in code, comments, CLI flags, fixtures and docs.
6. **No ML in the default path.** The old GGNN experiment was removed (it was trained on synthetic
   JavaScript). The plan for a learned second layer is to train on real labeled cases from the case log.
7. **Privacy.** Nothing is ever sent automatically. The case log is local, and `vetgate report` only
   prepares an issue for the user to review. Never store or export secrets, so snippets must fail closed.

## Layout

```
vetgate/cli.py          CLI: targets, --focus, --lang, --diff, --files-from, formats, exit codes; `report`/`feedback` subcommands
vetgate/core.py         finding schema (make_finding), severities, suppressions (vetgate-ignore), finalize, diff/file selection, text/compact/SARIF
vetgate/hook.py         Claude Code PostToolUse hook (`vetgate-hook`): medium+ anywhere, low only on changed lines; silent when clean
vetgate/feedback.py     local case log (~/.vetgate/findings.jsonl), resolve (fixed/suppressed), dataset export, issue report
vetgate/languages/__init__.py   registry: LANGUAGE_PACKAGES, for_path() (extension + optional accepts())
vetgate/languages/csharp/       common.py (parser, TaintAnalyzer, helpers), security.py, security_web.py, security_extra.py,
                                debug.py, quality.py, practices.py, practices_more.py
vetgate/languages/razor/        .cshtml/.razor: XSS_RAW_HTML
vetgate/languages/dotnetconfig/ appsettings*.json, web/app.config: HARDCODED_SECRET
vetgate/languages/nodejs/       common.py (parsers, TaintAnalyzer), security.py, cost.py (PAID_API_UNBOUNDED), practices.py
vetgate/languages/html/         .html/.htm/.vue/.svelte -> vetgate/markup.py
vetgate/markup.py               IMG_NO_ALT, CLICK_NO_KEYBOARD, SCRIPT_NO_SRI (also run for .jsx/.tsx and Razor)
fixtures/<lang>/*_fixture.*     regression fixtures (FIXTURE-RULES header + EXPECT markers)
tests/test_fixtures.py          stdlib unittest: fixtures, core, feedback/redaction
run_fixtures.py                 fixtures + false-positive targets (from --fp-target, $VETGATE_FP_TARGETS, vetgate.local.json)
docs/rules/csharp.md            rule reference: what is flagged, what is not, how to fix
SKILL.md                        agent skill: when to run the gate and how to act on findings
```

## Language pack contract

A pack in `vetgate/languages/<name>/__init__.py` exposes `NAME`, `EXTENSIONS`, `FOCUSES` (focus -> module id),
`is_test_file(path)`, an optional `accepts(path)`, and `analyze(path, source, focuses, options) ->
(findings, syntax_errors)`. Findings are built with `vetgate.core.make_finding` and must fill all four
why-fields. Register the pack in `LANGUAGE_PACKAGES`.

## Taint model (C#)

- Sources: `[From*]` string parameters, string parameters of `[Http*]` actions and of `app.Map*` lambdas,
  `Request.Query/Form/Headers/RouteValues/Cookies/Body`.
- Propagation: local assignments; well-known string/path builders only (`STRING_BUILDERS`: Format, Concat,
  Combine, Append...). Your own helpers propagate only through same-file *return summaries*. Call-site
  seeding taints a helper's parameters when a caller passes request data.
- Killed by numeric/Guid parsing, `Path.GetFileName`, encoders, methods named sanitize/validate/escape...,
  comparisons, and switch expressions with literal arms.
- "Leading" mode (SSRF, OPEN_REDIRECT): flagged only when request data controls the start (scheme/host).
- SQL also has `_SqlFlowTracer`: SQL text built in one helper and executed raw in another (max 4 hops).

## Commands

```
vetgate <paths> [--focus security,debug,quality,practices,all] [--format json|text|compact|sarif]
vetgate <repo> --diff [REF]          only changed files
vetgate feedback [--export cases.jsonl]
vetgate report FILE:LINE [--kind false-positive|missed-issue] [--open]
python -m unittest discover -s tests
python run_fixtures.py               needs vetgate.local.json (gitignored) with {"fp_targets": [...]}
```

On this machine use the ai-lab venv: `C:\Users\Feder\ai-lab\.venv\Scripts\python.exe`.

## Release process

1. Bump `version` in `pyproject.toml` and `vetgate/__init__.py`, and add a `CHANGELOG.md` entry.
2. Run `python -m unittest discover -s tests` and `python run_fixtures.py` (all green, 0 medium+ on targets).
3. Commit, push, then `git tag -a vX.Y.Z` and push the tag. `publish.yml` publishes to PyPI with Trusted
   Publishing (no token, action pinned by SHA).
4. Only release when the user explicitly asks.
5. GitHub push protection blocks provider-format secrets, so fixtures must use fake values that do not match
   real token formats.

## Calibration targets

- A private 1,250-file .NET codebase (path in `vetgate.local.json`, never committed): 0 medium+.
- Public repos used for false-positive triage: dotnet/eShop, nopSolutions/nopCommerce, bitwarden/server,
  jellyfin/jellyfin. The remaining medium+ hits there were reviewed and are true positives (e.g. stack trace
  returned in a Bitwarden SSO endpoint, tokens logged in eShop webhooks).

## Current state (0.3.x)

- C# security (22 rules): SQL_INJ, CMD_INJ, PATH_TRAVERSAL, INSECURE_DESERIALIZATION, HARDCODED_SECRET,
  WEAK_CRYPTO, SSRF, OPEN_REDIRECT, XSS_RAW_HTML, XXE, CERT_VALIDATION_DISABLED, JWT_VALIDATION_DISABLED,
  JWT_HTTPS_METADATA_DISABLED, INSECURE_RANDOM, CORS_PERMISSIVE, LDAP_INJ, XPATH_INJ, REGEX_INJECTION,
  INSECURE_COOKIE, LOG_SENSITIVE_DATA, EXCEPTION_DETAILS_IN_RESPONSE, ENDPOINT_NO_AUTH (low).
- Practices (12), quality (3), debug (3); Razor views; appsettings/web.config secrets.
- Feedback loop: local case log, fixed/suppressed labels, dataset export, reviewed GitHub reports.

## Next steps

1. **nodejs pack** (JS/TS, tree-sitter): CMD_INJ (child_process), CODE_INJECTION (eval/new Function/vm),
   SQL_INJ (pg/mysql2/knex.raw/$queryRawUnsafe), PATH_TRAVERSAL (fs/res.sendFile), HARDCODED_SECRET, plus
   SSRF and open redirect with the same leading-taint idea. Calibrate on real Express/Nest/Next repos.
2. Later: php pack, a ready-to-use GitHub Action (SARIF in PRs), a per-repo `.vetgate.toml`, a baseline mode
   (only new findings), and a learned second layer trained on exported cases once there are a few hundred.
