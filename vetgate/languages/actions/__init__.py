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
GATE_BYPASS            low     `continue-on-error: true` (a failing step no longer fails the job); `git commit / push
                               --no-verify` or HUSKY=0 in a `run:` step or a shell script (*.sh, *.bash); escalated by
                               the hook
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
CONTINUE_RE = re.compile(r"^\s*(?:-\s+)?continue-on-error\s*:\s*['\"]?true\b")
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


def _hook_skip(n: int, line: str) -> dict:
    return _f("GATE_BYPASS", n, "low", source=short(line.strip(), 80),
              guard="git hooks skipped: the commit / push checks do not run", sink="CI gate",
              reason="Fix what the hook reports instead of bypassing it.",
              module="actions-practices", escalate=True, language=NAME)


def _shell_gate_bypass(lines: list[str], focuses: list[str]) -> list[dict]:
    if "practices" not in focuses:
        return []
    return [_hook_skip(i, ln) for i, ln in enumerate(lines, start=1)
            if not ln.lstrip().startswith("#") and HOOK_SKIP_RE.search(ln.split(" #")[0])]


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
                if m and PR_HEAD_RE.search(m.group("val")):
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
        for i, c in enumerate(code, start=1):
            if CONTINUE_RE.match(c):
                out.append(_f(
                    "GATE_BYPASS", i, "low", source="continue-on-error: true",
                    guard="continue-on-error: a failing step no longer fails the job", sink="CI gate",
                    reason="Fix the failing step instead; if it is truly optional, say why in a comment.",
                    module="actions-practices", escalate=True))
    for f in out:
        f["language"] = NAME
    return out, False
