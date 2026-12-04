# Known vulnerabilities in deliberately vulnerable applications

Ground truth for real, multi-file applications. The small cases in `../cases` cannot measure data flow that
crosses files (controller, service, repository); these lists can.

**Status: ground truth only.** `score.py` does not read these files yet. They are published so the lists can be
reviewed and reused.

## What is here

One JSONL file per application, one known vulnerability (or documented fix) per line. No application code is
stored in this repository: each entry points to a file and line of the upstream project at a fixed commit.

| Application | Upstream | Entries | Cross-file | Safe |
|---|---|---|---|---|
| juice-shop | https://github.com/juice-shop/juice-shop | 33 | 7 | 11 |
| NodeGoat | https://github.com/OWASP/NodeGoat | 30 | 8 | 9 |
| dvws-node | https://github.com/snoopysecurity/dvws-node | 36 | 3 | 5 |
| vulnerable-node | https://github.com/cr0hn/vulnerable-node | 37 | 12 | 11 |
| WebGoat.NET | https://github.com/OWASP/WebGoat.NET | 23 | 9 | 6 |
| dvcsharp-api | https://github.com/appsecco/dvcsharp-api | 15 | 1 | 3 |

174 entries: 129 vulnerable, 45 safe, 40 where source and sink are in different files.

## How the lists were built

- From each application's own documentation of its intended flaws (challenge lists, lesson pages, tutorial
  text, code markers) and from reading the code.
- No scanner was run and no scanner output was used, so the lists are not shaped by any tool.
- Every `sink`, `source` and `path` line was checked against the file text at the recorded commit.

## Fields

`id`, `app`, `commit`, `upstream`, `language`, `cwe`, `category`, `label` (`vulnerable` or `safe`),
`sink` {file, line}, `source` {file, line}, `path` (hops between source and sink), `multi_file`, `hops`,
`evidence` (what documents the flaw), `confidence` (`documented+verified` or `verified-only`), `notes`.

## Limits

- Only data-flow flaws were pinned to code. Logic, configuration, access-control and dependency flaws that
  the applications document are mostly not listed.
- The `safe` entries of NodeGoat point to fixes that live inside comments, not to running code.
- Two juice-shop entries are vulnerable only when their challenge is enabled.
- The lists are not complete: an application has more flaws than its documentation names.
- PHP applications are not covered yet.
- Each application keeps its own license; check it before copying any of its code.
