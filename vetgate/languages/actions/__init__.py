"""GitHub Actions workflows pack (.github/workflows/*.yml). Line-based, no YAML library.

GHA_SCRIPT_INJECTION   high    `${{ github.event.issue.title }}` (or another attacker-controlled field: PR title / body /
                               head ref, comment / review body, commit message, head_ref...) expanded inside `run:` or
                               an actions/github-script `script:`: the text is pasted into the script before it runs
GHA_PR_TARGET_CHECKOUT high    `pull_request_target` / `workflow_run` workflow that checks out the pull request's head
                               (`ref: ${{ github.event.pull_request.head.sha }}`): untrusted code runs with secrets and
                               a write token
GHA_PERMISSIONS_BROAD  medium  `permissions: write-all`
                       low     no `permissions:` block anywhere: the token gets the repository default (often write)
GHA_ACTION_UNPINNED    low     third-party `uses: owner/repo@tag-or-branch` (not a 40-char commit SHA), docker image
                               without a digest; first-party `actions/*` and `github/*` and local `./` actions are fine
GATE_BYPASS            low     `continue-on-error: true` on a step / job that runs a test, lint, type-check or security
                               scan (not on uploads, coverage, bundle reports, experimental / nightly jobs, or with a
                               comment saying why); a test / lint / scan command ending in `|| true` / `|| exit 0`;
                               `git commit / push --no-verify` or HUSKY=0 in a `run:` step or a shell script (*.sh,
                               *.bash); escalated by the hook
"""
import re
from pathlib import Path

from ...core import make_finding, short

NAME = "actions"
EXTENSIONS = {".yml", ".yaml", ".sh", ".bash"}
SHELL_SUFFIXES = {".sh", ".bash"}
MATCH_BY_NAME = True
FOCUSES = {"security": "actions-security", "practices": "actions-practices"}
MAX_BYTES = 1_000_000


def accepts(path: Path) -> bool:
    if path.suffix.lower() not in EXTENSIONS:
        return False
    if path.suffix.lower() in SHELL_SUFFIXES:
        return True  # only the git-hook bypass check runs on shell scripts
    parent = path.parent
    if parent.name == "workflows" and parent.parent.name == ".github":
        return True
    return "_fixture" in path.name and parent.name == "actions"


def is_test_file(path: Path) -> bool:
    return False


UNTRUSTED_RE = re.compile(
    r"github\.(?:event\.(?:issue\.(?:title|body)|"
    r"pull_request\.(?:title|body|head\.(?:ref|label)|head\.repo\.(?:description|homepage|default_branch))|"
    r"comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\.[^}]*?\.page_name|"
    r"commits\.[^}]*?\.(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|"
    r"workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name))|"
    r"pull_requests\.[^}]*?\.head\.ref))|head_ref)\b")
EXPR_RE = re.compile(r"\$\{\{(.*?)\}\}")
BOOLEAN_EXPR_RE = re.compile(r"\b(?:contains|startsWith|endsWith)\s*\(|[!=]=")
VALUE_EXPR_RE = re.compile(r"&&|\|\||\b(?:format|join|toJSON|fromJSON)\s*\(")  # can still evaluate to the text
SCRIPT_KEY_RE = re.compile(r"^(?P<indent>\s*)(?:-\s+)?(?P<key>run|script):\s*(?P<val>.*)$")
USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*['\"]?(?P<ref>[^'\"\s#]+)")
REF_RE = re.compile(r"^\s*(?:-\s+)?(?:ref|repository):\s*(?P<val>.+)$")
PR_HEAD_RE = re.compile(r"(?i)github\.event\.pull_request\.(?:head\.(?:sha|ref|repo\.full_name)|merge_commit_sha)|"
                        r"github\.head_ref|refs/pull/|\bpull/\$\{\{|"
                        r"github\.event\.workflow_run\.head_(?:sha|branch|repository\.full_name)")
PR_FETCH_RE = re.compile(r"(?i)\bgh\s+pr\s+checkout\b|\bgit\s+(?:fetch|checkout|pull)\b[^#\n]*\bpull/|"
                         r"\bgit\s+fetch\b[^#\n]*(?:head\.(?:sha|ref)|merge_commit_sha|head_ref)")
TRIGGER_RE = re.compile(r"\b(?:pull_request_target|workflow_run)\b")
PERM_BLOCK_RE = re.compile(r"^\s*permissions\s*:")
WRITE_ALL_RE = re.compile(r"^\s*permissions\s*:\s*['\"]?write-all\b")
HOOK_SKIP_RE = re.compile(r"\bgit\s+(?:-\w+\s+\S+\s+)*(?:commit|push|merge|rebase|cherry-pick|am|revert)\b[^|;&]*\s--no-verify\b|"
                          r"\bHUSKY\s*=\s*0\b|\bHUSKY_SKIP_HOOKS\b")
SEV_RAISED_RE = re.compile(r"\bvetgate\b[^|;&\n]*--min-severity(?:\s+|=)['\"]?high\b")
CONTINUE_RE = re.compile(r"^\s*(?:-\s+)?continue-on-error\s*:\s*['\"]?true\b")
# What a step / job does. A gate (tests, lint, type-check, security scan) must not be allowed to fail silently; an
# upload, a coverage / bundle report or an experimental job is optional by nature.
GATE_STEP_RE = re.compile(
    r"(?i)\b(?:tests?|jest|vitest|mocha|pytest|phpunit|rspec|karma|cypress|playwright|e2e|lint\w*|eslint|stylelint|"
    r"prettier|tsc|typecheck|type-check|mypy|phpstan|psalm|phpcs|ruff|flake8|pylint|clippy|golangci-lint|rubocop|"
    r"semgrep|snyk|trivy|codeql|dependency-check|audit|verify|check|checks)\b")
OPTIONAL_STEP_RE = re.compile(
    r"(?i)codecov|coveralls|upload|artifact|cache|notif|slack|discord|comment|badge|sarif|summary|bundle|size|benchmark|"
    r"lighthouse|preview|translat|crowdin|sonar|changelog|release|publish|deploy|experimental|unstable|nightly|canary|"
    r"attempt|retry|retries|re-?run|allow[-_ ]?fail|optional|flaky|beta|\bnext\b|\bedge\b|snapshot|telemetry|stats")
GATE_CMD_FAIL_OPEN_RE = re.compile(
    r"(?i)\b(?:(?:npm|yarn|pnpm)\s+(?:run\s+)?(?:test|lint)\w*|jest|vitest|mocha|pytest|phpunit|rspec|eslint|tsc|mypy|"
    r"phpstan|psalm|phpcs|ruff|flake8|pylint|golangci-lint|go\s+(?:test|vet)|cargo\s+(?:test|clippy)|dotnet\s+test|"
    r"semgrep|(?:npm|yarn|pnpm)\s+audit)\b[^|;&#\n]*\|\|\s*(?:true|exit\s+0|:)\s*$")
COMMENT_NOTE_RE = re.compile(r"#\s*(.*)$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
FIRST_PARTY = ("actions/", "github/")


def _f(rule, line, severity, source, guard, sink, reason, module="actions-security", **extra):
    f = make_finding(rule, line, severity=severity, source=source, guard=guard, sink=sink, reason=reason)
    f["module"] = module
    f.update(extra)
    return f


def _yaml_code(line: str) -> str:
    """The line without a YAML comment (`#` at the start or after whitespace, outside quotes)."""
    quote = None
    for i, ch in enumerate(line):
        if ch in "'\"":
            quote = None if quote == ch else (quote or ch)
        elif ch == "#" and quote is None and (i == 0 or line[i - 1].isspace()):
            return line[:i]
    return line


def _script_lines(lines: list[str]):
    """(line number, text) of every line inside a run: / script: value (inline or block scalar)."""
    i = 0
    while i < len(lines):
        m = SCRIPT_KEY_RE.match(lines[i])
        if not m:
            i += 1
            continue
        val = m.group("val").strip()
        key_col = len(m.group("indent")) + (lines[i][len(m.group("indent")):].startswith("-") and 2 or 0)
        if val and val[0] not in "|>":
            yield i + 1, val
            i += 1
            continue
        j = i + 1
        while j < len(lines):
            s = lines[j]
            if s.strip() and len(s) - len(s.lstrip()) <= key_col:
                break
            yield j + 1, s
            j += 1
        i = j


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _noted(lines: list[str], idx: int) -> bool:
    """A comment of three or more words on the line itself or right above it: someone wrote down why."""
    def words(t: str) -> int:
        return len(re.findall(r"[A-Za-z]{2,}", re.sub(r"EXPECT:.*", "", t)))  # fixture markers are not notes
    m = COMMENT_NOTE_RE.search(lines[idx]) if re.search(r"\s#", lines[idx]) else None
    if m and words(m.group(1)) >= 3:
        return True
    j = idx - 1
    while j >= 0 and not lines[j].strip():
        j -= 1
    return j >= 0 and lines[j].lstrip().startswith("#") and words(lines[j]) >= 3


def _gate_continue(lines: list[str], code: list[str], idx: int) -> bool:
    """True when the `continue-on-error: true` at lines[idx] lets a test / lint / type-check / security scan fail
    silently: its step (or its job) runs such a command, is not optional by nature (upload, coverage, bundle report,
    experimental / nightly job) and carries no comment saying why."""
    if _noted(lines, idx):
        return False
    first = code[idx].lstrip()
    key_col = _indent(code[idx]) + (2 if first.startswith("-") else 0)
    start, kind = idx, "step"
    if not first.startswith("-"):
        j = idx - 1
        while j >= 0:
            if code[j].strip():
                ind = _indent(code[j])
                if ind < key_col:
                    start = j
                    kind = "step" if ind == key_col - 2 and code[j].lstrip().startswith("-") else "job"
                    break
            j -= 1
        else:
            return False
    if kind == "step" and _noted(lines, start):
        return False
    base = _indent(code[start])
    end = start + 1
    while end < len(code) and (not code[end].strip() or _indent(code[end]) > base):
        end += 1
    block = [c for c in code[start:end] if c.strip()]
    sid = next((m.group(1) for c in block if (m := re.match(r"^\s*(?:-\s+)?id\s*:\s*['\"]?([\w-]+)", c))), None)
    if sid and re.search(rf"steps\.{re.escape(sid)}\.(?:outcome|conclusion)\b", "\n".join(code)):
        return False  # a later step reads the outcome: the failure is handled explicitly
    text = "\n".join(block)
    if kind == "job":  # judged by the job's key and name, then by what its steps run
        label = block[0] + "\n" + "\n".join(c for c in block if re.match(r"^\s*name\s*:", c))[:200]
    else:
        label = "\n".join(c for c in block if re.match(r"^\s*(?:-\s+)?(?:name|uses)\s*:", c))
    if OPTIONAL_STEP_RE.search(label) or re.search(r"(?i)sarif", text):  # a scan that reports through SARIF
        return False
    return bool(GATE_STEP_RE.search(text))


NOT_PRT_IF_RE = re.compile(r"^\s*(?:-\s+)?if\s*:.*(?:event_name\s*!=\s*['\"]pull_request_target['\"]|"
                           r"['\"]pull_request_target['\"]\s*!=\s*github\.event_name)")


def _checkout_step_unsafe(code: list[str], idx: int) -> bool:
    """False when the `ref:` at code[idx] is not the input of an actions/checkout step, or that step (or its job)
    is skipped under pull_request_target by an `if: github.event_name != 'pull_request_target'`."""
    key_col = _indent(code[idx])
    j = idx
    while j >= 0:
        c = code[j]
        if c.strip() and _indent(c) < key_col and c.lstrip().startswith("-"):
            break
        if c.strip() and _indent(c) < key_col - 2 and not c.lstrip().startswith("-"):
            return True  # not inside a step list: keep the old behaviour
        j -= 1
    else:
        return True
    base = _indent(code[j])
    end = j + 1
    while end < len(code) and (not code[end].strip() or _indent(code[end]) > base):
        end += 1
    block = code[j:end]
    uses = next((m.group("ref") for c in block if (m := USES_RE.match(c))), None)
    if uses is not None and "checkout" not in uses.lower():
        return False  # `ref:` belongs to another action (a tag sanitizer, a deploy action...)
    if any(NOT_PRT_IF_RE.match(c) and _indent(c) <= base + 2 for c in block):
        return False
    return True


def _hook_skip(n: int, line: str) -> dict:
    return _f("GATE_BYPASS", n, "low", source=short(line.strip(), 80),
              guard="git hooks skipped: the commit / push checks do not run", sink="CI gate",
              reason="Fix what the hook reports instead of bypassing it.",
              module="actions-practices", escalate=True, language=NAME)


def _sev_raised(n: int, line: str) -> dict:
    return _f("GATE_BYPASS", n, "low", source=short(line.strip(), 80),
              guard="vetgate runs with --min-severity high: medium findings no longer block",
              sink="CI gate", reason="Keep the default threshold and fix the medium findings.",
              module="actions-practices", escalate=True, language=NAME)


def _shell_gate_bypass(lines: list[str], focuses: list[str]) -> list[dict]:
    if "practices" not in focuses:
        return []
    out = []
    for i, ln in enumerate(lines, start=1):
        code_ln = ln.split(" #")[0]
        if ln.lstrip().startswith("#"):
            continue
        if HOOK_SKIP_RE.search(code_ln):
            out.append(_hook_skip(i, ln))
        elif SEV_RAISED_RE.search(code_ln):
            out.append(_sev_raised(i, ln))
    return out


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    if len(source) > MAX_BYTES:
        return [], False
    text = source.decode("utf-8", errors="ignore")
    lines = text.splitlines()
    if path.suffix.lower() in SHELL_SUFFIXES:
        return _shell_gate_bypass(lines, focuses), False
    code = [_yaml_code(ln) for ln in lines]
    out: list[dict] = []
    if "security" in focuses:
        for n, s in _script_lines(lines):
            for m in EXPR_RE.finditer(s):
                expr = m.group(1)
                if BOOLEAN_EXPR_RE.search(expr) and not VALUE_EXPR_RE.search(expr):
                    continue  # contains() / startsWith() / == comparisons expand to true / false, not the text
                u = UNTRUSTED_RE.search(expr)
                if u:
                    out.append(_f(
                        "GHA_SCRIPT_INJECTION", n, "high", source=f"${{{{ {u.group(0)} }}}}",
                        guard="attacker-controlled text is pasted into the script before it runs",
                        sink="run: / github-script shell",
                        reason="Pass the value through env: (TITLE: ${{ github.event.issue.title }}) and use \"$TITLE\" "
                               "in the script."))
                    break
        if any(TRIGGER_RE.search(c) for c in code):
            for i, c in enumerate(code, start=1):
                m = REF_RE.match(c)
                if m and PR_HEAD_RE.search(m.group("val")) and _checkout_step_unsafe(code, i - 1):
                    out.append(_f(
                        "GHA_PR_TARGET_CHECKOUT", i, "high", source=short(m.group("val").strip(), 80),
                        guard="pull_request_target / workflow_run checks out the pull request's own code",
                        sink="steps with secrets and a write token",
                        reason="Check out the base branch only; run untrusted PR code in a pull_request workflow "
                               "without secrets."))
            for n, s in _script_lines(lines):
                if PR_FETCH_RE.search(_yaml_code(s)):
                    out.append(_f(
                        "GHA_PR_TARGET_CHECKOUT", n, "high", source=short(s.strip(), 80),
                        guard="pull_request_target / workflow_run fetches the pull request's own code",
                        sink="steps with secrets and a write token",
                        reason="Check out the base branch only; run untrusted PR code in a pull_request workflow "
                               "without secrets."))
        for i, c in enumerate(code, start=1):
            if WRITE_ALL_RE.match(c):
                out.append(_f(
                    "GHA_PERMISSIONS_BROAD", i, "medium", source="permissions: write-all",
                    guard="every scope of GITHUB_TOKEN is writable", sink="repository, packages, releases",
                    reason="Grant only what the job needs (permissions: contents: read, plus the specific write)."))
            m = USES_RE.match(c)
            if m:
                ref = m.group("ref")
                if ref.startswith("./") or ref.startswith(FIRST_PARTY):
                    continue
                if ref.startswith("docker://"):
                    if "@sha256:" not in ref:
                        out.append(_f("GHA_ACTION_UNPINNED", i, "low", source=ref,
                                      guard="docker image without a digest", sink="workflow step",
                                      reason="Pin the image by digest (docker://image@sha256:<digest>)."))
                    continue
                name, _, ver = ref.partition("@")
                if not SHA_RE.match(ver):
                    out.append(_f("GHA_ACTION_UNPINNED", i, "low", source=ref,
                                  guard=f"third-party action pinned to a movable ref ({ver or 'none'})",
                                  sink="workflow step with the job's token and secrets",
                                  reason="Pin the action to a full commit SHA (owner/repo@<40-char sha> # vX.Y)."))
        if lines and not any(PERM_BLOCK_RE.match(c) for c in code):
            out.append(_f(
                "GHA_PERMISSIONS_BROAD", 1, "low", source="no permissions: block",
                guard="GITHUB_TOKEN gets the repository default, often read/write on everything",
                sink="every job of the workflow",
                reason="Add a top-level permissions: block (contents: read) and widen it per job."))
    if "practices" in focuses:
        out += [_hook_skip(n, ln) for n, ln in _script_lines(lines)
                if not ln.lstrip().startswith("#") and HOOK_SKIP_RE.search(_yaml_code(ln))]
        out += [_sev_raised(n, ln) for n, ln in _script_lines(lines)
                if not ln.lstrip().startswith("#") and SEV_RAISED_RE.search(_yaml_code(ln))]
        for i, c in enumerate(code, start=1):
            if CONTINUE_RE.match(c) and _gate_continue(lines, code, i - 1):
                out.append(_f(
                    "GATE_BYPASS", i, "low", source="continue-on-error: true",
                    guard="continue-on-error: a failing test / lint / scan no longer fails the job", sink="CI gate",
                    reason="Fix the failing step instead; if it is truly optional, say why in a comment.",
                    module="actions-practices", escalate=True))
        for n, ln in _script_lines(lines):
            code_ln = _yaml_code(ln)
            if not ln.lstrip().startswith("#") and GATE_CMD_FAIL_OPEN_RE.search(code_ln.rstrip()) \
                    and not _noted(lines, n - 1):
                out.append(_f(
                    "GATE_BYPASS", n, "low", source=short(ln.strip(), 80),
                    guard="the command's failure is swallowed (`|| true`): the step passes whatever it reports",
                    sink="CI gate", reason="Let the step fail, or say why it is optional in a comment.",
                    module="actions-practices", escalate=True))
    for f in out:
        f["language"] = NAME
    return out, False
