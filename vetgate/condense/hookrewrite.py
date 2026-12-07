"""PreToolUse(Bash) hook prototype: rewrite known noisy commands to `vetgate run -- <cmd>` via `updatedInput`.

Not installed anywhere by vetgate. See docs/condense-hook.md for the settings snippet.
Env: VETGATE_CONDENSE=0 disables, VETGATE_BIN overrides the executable name.
The hook only rewrites (updatedInput): it never emits a permissionDecision, so Claude Code's normal permission flow decides.
"""
from __future__ import annotations

import json
import os
import re
import sys

# command (after an optional `cd DIR &&`) must start with one of these
NOISY = [   # exact subcommands only: every pattern ends at whitespace or end of command
    r"dotnet\s+(test|build|publish|restore|msbuild|vstest)(?=\s|$)",
    r"msbuild(?=\s|$)",
    r"(py\.test|pytest)(?=\s|$)",
    r"(python3?|py)(\s+-3)?\s+-m\s+pytest(?=\s|$)",
    r"uv\s+run\s+(python\s+-m\s+)?pytest(?=\s|$)",
    r"(npx\s+)?(--no-install\s+)?(jest|vitest|mocha|tsc|eslint)(?=\s|$)",
    r"(npm|pnpm|yarn|bun)\s+(run\s+)?(test|t|build|lint|typecheck|check)(?=\s|$)",
]
NOISY_RE = re.compile(r"^(?:" + "|".join(NOISY) + r")")
SHELL_META = re.compile(r"[|;<>`\n]|\$\(|&(?!&)|\|\|")
WATCH_RE = re.compile(r"(?:^|\s)(?:--watch\S*|-w|--watchAll\S*|watch|--ui|--inspect\S*)(?:\s|$)|\bdotnet\s+watch\b")
_Q ="[^\"'$`\\\\;&|<>\\n]+"   # quoted path: no expansion, escape or control characters
CD_PREFIX = re.compile(r"^(cd\s+(?:[\w./:\\-]+|\"" + _Q + "\"|'" + _Q + r"')\s*&&\s*)")


def _settings_files(cwd: str | None):
    """(files, ok). ok=False when the project root cannot be determined. Fail closed: callers must not rewrite then."""
    project = os.environ.get("CLAUDE_PROJECT_DIR") or cwd
    if not project or not os.path.isdir(project):
        return [], False
    home = os.path.expanduser("~")
    files = [os.path.join(home, ".claude", "settings.json"), os.path.join(home, ".claude", "settings.local.json")]
    roots = [project]
    if cwd and os.path.isdir(cwd):
        cur = os.path.abspath(cwd)
        while True:                                    # cwd and every ancestor up to the git root (or the filesystem root)
            roots.append(cur)
            if os.path.exists(os.path.join(cur, ".git")):
                break
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent
    seen = set()
    for r in roots:
        r = os.path.abspath(r)
        if r in seen:
            continue
        seen.add(r)
        files += [os.path.join(r, ".claude", "settings.json"), os.path.join(r, ".claude", "settings.local.json")]
    for m in ("C:/Program Files/ClaudeCode", "/etc/claude-code", "/Library/Application Support/ClaudeCode"):
        files.append(m + "/managed-settings.json")
        d = m + "/managed-settings.d"
        if os.path.isdir(d):
            try:
                files += sorted(os.path.join(d, x) for x in os.listdir(d) if x.endswith(".json"))
            except OSError:
                return [], False
    return files, True


def _bash_rule_patterns(cwd: str | None):
    """(patterns, ok): every Bash deny/ask rule from the settings files Claude Code loads. ok=False when a file cannot be read/parsed."""
    pats: list = []
    files, ok = _settings_files(cwd)
    if not ok:
        return [], False
    for f in files:
        if not os.path.isfile(f):
            continue
        try:
            with open(f, encoding="utf-8-sig") as fh:
                perms = (json.load(fh) or {}).get("permissions") or {}
            rules = [r for k in ("deny", "ask") for r in (perms.get(k) or [])]
        except Exception:
            return [], False                          # unsure -> do not rewrite
        for r in rules:
            if not isinstance(r, str):
                return [], False
            if r == "Bash" or r == "Bash()":
                pats.append("*")
            elif r.startswith("Bash(") and r.endswith(")"):
                pats.append(r[5:-1])
    return pats, True


def _ws(x: str) -> str:
    return re.sub(r"\s+", " ", x).strip()


def _could_match(pattern: str, command: str) -> bool:
    """Conservative: True if the rule might apply to the command (glob match, or one is a prefix of the other)."""
    pat = _ws(pattern)
    if pat.endswith(":*"):
        pat = pat[:-2] + " *"
    lit = pat.split("*", 1)[0].rstrip()
    cmd = _ws(command)
    if pat == "*" or not lit:
        return True
    if re.fullmatch(".*".join(re.escape(x) for x in pat.split("*")), cmd, re.S):
        return True
    return cmd.startswith(lit) or lit.startswith(cmd)


def blocked_by_rules(command: str, cwd: str | None) -> bool:
    pats, ok = _bash_rule_patterns(cwd)
    if not ok:
        return True
    cmd = _ws(command)
    inner = _ws(CD_PREFIX.sub("", command.strip(), count=1))
    return any(_could_match(p, c) for p in pats for c in {cmd, inner})


def rewrite(command: str, binary: str | None = None, cwd: str | None = None, check_rules: bool = False) -> str | None:
    """New command string, or None when the command should be left alone."""
    if os.environ.get("VETGATE_CONDENSE") == "0":
        return None
    if re.search(r"[\t\r\f\v]", command):          # whitespace we cannot normalise the way the permission matcher might: leave alone
        return None
    cmd = command.strip()
    if not cmd or "vetgate run" in cmd or "vetgate " + "condense" in cmd:
        return None
    prefix = ""
    m = CD_PREFIX.match(cmd)
    if m:
        prefix, cmd = m.group(1), cmd[m.end():].lstrip()
    # a single `&&` is only allowed inside the cd prefix: anything chained after the tool call is left alone
    if SHELL_META.search(cmd) or "&&" in cmd:
        return None
    if not NOISY_RE.match(cmd):
        return None
    if WATCH_RE.search(cmd):      # long-running watchers never finish: condensing would hide everything until killed
        return None
    if check_rules and blocked_by_rules(command, cwd):     # a deny/ask rule might apply to the original: never change what it matches
        return None
    exe = binary or os.environ.get("VETGATE_BIN") or "vetgate"
    return f"{prefix}{exe} run -- {cmd}"


def main(argv=None) -> int:
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0                      # never block the tool call because of a hook problem
    if data.get("tool_name") != "Bash":
        return 0
    ti = data.get("tool_input") or {}
    new = rewrite(ti.get("command", ""), cwd=data.get("cwd") or os.getcwd(), check_rules=True)
    if new is None:
        return 0
    out = {"hookEventName": "PreToolUse",
           "permissionDecisionReason": "vetgate: condensed command output (full log path is printed)",
           "updatedInput": {**ti, "command": new}}      # updatedInput replaces the whole tool_input
    print(json.dumps({"hookSpecificOutput": out}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
