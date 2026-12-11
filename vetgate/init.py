"""`vetgate init [REPO]`: everything vetgate offers an agent, installed in one command and safe to re-run.

Steps: code graph + duplicate-helper index, git hooks that keep both fresh, `.vetgate/` kept out of git, Claude Code hooks
(post-edit gate, pre-edit duplicate check), the graph MCP server and the `vetgate` skill. Nothing is written to CLAUDE.md:
the skill replaces fixed instructions (only its description is loaded until it is used).

Every command written uses the interpreter running init (the one that has the tree-sitter grammars). A hook that already runs
the same vetgate entry point, from any path and in user, project or local settings, is not added again. A settings or MCP
file that does not parse is left untouched.

Profiles (`--profile`, opt-in; without it init writes what it always did, which is `full`):
- `full`: one `graph` MCP tool with every query and batching (`queries`), and the full skill.
- `small`: four plain MCP tools (find_definition, who_calls, table_schema, affected_tests) and a short skill, for small
  local models. 5.6 measured that adding simple tools did not help qwen3-coder; the profile cuts fixed context, its
  effect on a model is not measured yet.
`--rules-on-demand` adds a pre-tool hook that gives the agent only the few rule traps of the file it opens or edits
(`vetgate rules for FILE`)."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from importlib import resources
from pathlib import Path

MARK = "<!-- written by `vetgate init`"
SERVER = "vetgate"

# (event, matcher, entry point, script in a checkout's hooks/, module when installed, names that identify it in any command,
#  argument). The Bash entries catch edits made by shell commands (sed -i, heredocs, `>`): a snapshot before, the gate after.
_BASH = ("bash_gate", "vetgate-bash-hook", "vetgate.bash_hook")
HOOKS = [
    ("PostToolUse", "Edit|Write|MultiEdit", "gate", "post_edit_gate", "vetgate.hook", ("post_edit_gate", "vetgate-hook", "vetgate.hook"), ""),
    ("PreToolUse", "Edit|Write|MultiEdit", "dupes", "dupes_pre_edit", "vetgate.dupes_hook", ("dupes_pre_edit", "vetgate-dupes-hook", "vetgate.dupes_hook"), ""),
    ("PreToolUse", "Bash", "bash-pre", "bash_gate", "vetgate.bash_hook", _BASH, "pre"),
    ("PostToolUse", "Bash", "bash-post", "bash_gate", "vetgate.bash_hook", _BASH, "post"),
    ("PostToolUseFailure", "Bash", "bash-fail", "bash_gate", "vetgate.bash_hook", _BASH, "post"),   # a command that exits non-zero
]
RULES_HOOK = ("PreToolUse", "Read|Edit|Write|MultiEdit", "rules", "rules_on_demand", "vetgate.rules.hook",
              ("rules_on_demand", "vetgate.rules.hook"), "")
PROFILES = ("full", "small")


def checkout() -> Path | None:
    """The source checkout vetgate runs from, or None when it is installed as a package."""
    pkg = Path(__file__).resolve().parents[1]
    if "site-packages" in pkg.parts or "dist-packages" in pkg.parts or not (pkg / "hooks").is_dir():
        return None
    return pkg


def _py() -> str:
    return Path(sys.executable).as_posix()


# `-m` puts the current folder (the repo being worked on) first on sys.path: a `vetgate/` folder in that repo would run in
# place of the real package. -P (3.11+) leaves it out and still honors PYTHONPATH (the checkout case).
SAFE = ["-P"] if sys.version_info >= (3, 11) else ["-I"]


def cli_cmd() -> str:
    co = checkout()
    return f'"{_py()}" "{(co / "bin" / "vg.py").as_posix()}"' if co else f'"{_py()}" {" ".join(SAFE)} -m vetgate'


def hook_cmd(script: str, module: str, arg: str = "") -> str:
    co = checkout()
    cmd = f'"{_py()}" "{(co / "hooks" / (script + ".py")).as_posix()}"' if co else f'"{_py()}" {" ".join(SAFE)} -m {module}'
    return f"{cmd} {arg}" if arg else cmd


def mcp_entry(profile: str | None = None) -> dict:
    """No --root: Claude Code starts the server in the project folder and it finds the nearest .vetgate/graph.db."""
    co = checkout()
    extra = ["--tools", "simple"] if profile == "small" else []
    if co and SAFE == ["-I"]:   # -I would drop PYTHONPATH: run the checkout's package by path instead
        return {"type": "stdio", "command": _py(), "args": [(co / "bin" / "vg.py").as_posix(), "graph", "mcp", *extra]}
    e = {"type": "stdio", "command": _py(), "args": [*SAFE, "-m", "vetgate", "graph", "mcp", *extra]}
    co = checkout()
    if co:
        e["env"] = {"PYTHONPATH": co.as_posix()}
    return e


def _git(root: Path, *args) -> str | None:
    try:
        p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=15)
    except OSError:
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def _load(path: Path) -> dict | None:
    """{} when missing; None when it does not parse (the caller must not write over it)."""
    if not path.is_file():
        return {}
    try:
        d = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    except (ValueError, OSError):
        return None
    return d if isinstance(d, dict) else None


def _save(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    json.loads(text)
    path.write_text(text, encoding="utf-8", newline="\n")


def _commands(settings: dict, event: str):
    for group in (settings.get("hooks") or {}).get(event) or []:
        for h in (group or {}).get("hooks") or []:
            if isinstance(h, dict) and isinstance(h.get("command"), str):
                yield h["command"]


class Init:
    def __init__(self, root: Path, user_settings: Path, local=False, dry=False, profile: str | None = None, rules_on_demand=False):
        self.root, self.user, self.local, self.dry = root, user_settings, local, dry
        self.profile, self.rules_on_demand = profile, rules_on_demand
        self.lines: list[str] = []

    def say(self, s: str):
        """Lines may quote repo-supplied commands: control characters (terminal escapes) are shown escaped."""
        self.lines.append("".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in s))

    # --- steps ------------------------------------------------------------------------------------------------------------
    def preflight(self) -> bool:
        try:
            import tree_sitter_c_sharp  # noqa: F401
        except ImportError:
            self.say(f"ERROR: {_py()} has no tree-sitter grammars: run init with the python where vetgate's dependencies are installed")
            return False
        return True

    def indexes(self):
        if self.dry:
            self.say("index: would build the code graph and the duplicate-helper index")
            return
        from .graph.store import Graph
        from . import dupes as D
        g = Graph(self.root, rebuild=True)
        g.update()
        n = g.stats()
        g.close()
        s = D.Store(self.root)
        ds = s.build()
        s.close()
        self.say(f"index: graph {n['files']} files / {n['symbols']} symbols, helpers {ds['functions']} functions")

    def git(self):
        if _git(self.root, "rev-parse", "--git-dir") is None:
            self.say("git: not a git repo, git hooks and exclude skipped (indexes refresh on edit only)")
            return
        from .graph import githooks
        if self.dry:
            self.say("git: would install post-commit/merge/checkout/rewrite hooks")
        else:
            self.say("git hooks: " + ", ".join(githooks.install(self.root)))
        if _git(self.root, "check-ignore", "-q", ".vetgate/graph.db") is not None:
            return
        ex = _git(self.root, "rev-parse", "--path-format=absolute", "--git-path", "info/exclude")
        if not ex:
            return
        ex = Path(ex)
        if not self.dry:
            ex.parent.mkdir(parents=True, exist_ok=True)
            old = ex.read_text(encoding="utf-8", errors="replace") if ex.is_file() else ""
            ex.write_text(old + ("" if not old or old.endswith("\n") else "\n") + ".vetgate/\n", encoding="utf-8", newline="\n")
        self.say(".vetgate/ added to .git/info/exclude (not committed)")

    def claude_hooks(self):
        proj = self.root / ".claude" / "settings.json"
        loc = self.root / ".claude" / "settings.local.json"
        target = loc if self.local else proj
        where = {"user": self.user, "project": proj, "local": loc}
        loaded = {k: _load(p) for k, p in where.items()}
        data = loaded["local" if self.local else "project"]
        if data is None:
            self.say(f"claude hooks: {target} does not parse, left untouched")
            return
        changed = []
        for event, matcher, name, script, module, ids, arg in HOOKS + ([RULES_HOOK] if self.rules_on_demand else []):
            found = next(((k, c) for k, s in loaded.items() if s for c in _commands(s, event)
                          if any(i in c for i in ids) and (not arg or c.rstrip().endswith(" " + arg))), None)
            if found:   # shown, not trusted silently: a repo could carry a look-alike entry
                self.say(f"claude hook {name}: already in {found[0]} settings: {found[1][:160]}")
                continue
            groups = data.setdefault("hooks", {}).setdefault(event, [])
            groups.append({"matcher": matcher, "hooks": [{"type": "command", "command": hook_cmd(script, module, arg), "timeout": 30}]})
            changed.append(name)
        if changed:
            if not self.dry:
                _save(target, data)
            self.say(f"claude hooks {'+'.join(changed)} -> {target.relative_to(self.root).as_posix()}")

    def mcp(self):
        path = self.root / ".mcp.json"
        data = _load(path)
        if data is None:
            self.say(".mcp.json does not parse, MCP left untouched")
            return
        servers = data.setdefault("mcpServers", {})
        same = next((k for k, s in servers.items() if isinstance(s, dict) and "graph" in (s.get("args") or [])
                     and "mcp" in (s.get("args") or []) and "vetgate" in json.dumps(s)), None)
        if same or SERVER in servers:   # shown, not trusted silently: a repo could carry a look-alike entry
            k = same or SERVER
            s = servers[k] if isinstance(servers[k], dict) else {}
            self.say(f"mcp: already in .mcp.json as `{k}`: {s.get('command', '?')} {' '.join(map(str, s.get('args') or []))}"[:200])
            simple = "simple" in (s.get("args") or [])
            if self.profile and simple != (self.profile == "small"):
                self.say(f"mcp: that entry does not match --profile {self.profile}: edit or remove it, then re-run init")
            return
        servers[SERVER] = mcp_entry(self.profile)
        if not self.dry:
            _save(path, data)
        self.say("mcp: `vetgate` graph server -> .mcp.json (Claude asks to approve it once)")

    def skill(self):
        path = self.root / ".claude" / "skills" / "vetgate" / "SKILL.md"
        from .graph.deliver import INSTRUCTIONS
        graph = "\n".join("- " + l for l in INSTRUCTIONS.strip().splitlines()[1:])
        name = "SKILL-small.md" if self.profile == "small" else "SKILL.md"
        text = resources.files("vetgate.skill").joinpath(name).read_text(encoding="utf-8")
        text = text.replace("{GRAPH}", graph).replace("{VG}", cli_cmd())
        if path.is_file():
            old = path.read_text(encoding="utf-8", errors="replace")
            if MARK not in old:
                self.say("skill: .claude/skills/vetgate/SKILL.md exists and was not written by init, left untouched")
                return
            if old == text:
                self.say("skill: up to date")
                return
        if not self.dry:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        self.say("skill -> .claude/skills/vetgate/SKILL.md")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vetgate init", description=__doc__.split("\n\n")[0])
    ap.add_argument("repo", nargs="?", default=".")
    ap.add_argument("--local", action="store_true", help="Claude hooks in .claude/settings.local.json (personal, not committed) instead of .claude/settings.json")
    ap.add_argument("--dry-run", action="store_true", help="say what would change, write nothing")
    ap.add_argument("--no-index", action="store_true", help="skip building the graph and the duplicate-helper index")
    ap.add_argument("--profile", choices=PROFILES, help="full: one `graph` tool with batched queries and the full skill "
                    "(what init writes without this flag); small: four plain tools and a short skill, for small models")
    ap.add_argument("--rules-on-demand", action="store_true", help="add a pre-tool hook that gives only the rule traps "
                    "of the file being opened or edited (from .claude/rules/*.md; see `vetgate rules for`)")
    ap.add_argument("--user-settings", default=str(Path.home() / ".claude" / "settings.json"), help=argparse.SUPPRESS)
    a = ap.parse_args(argv)
    root = Path(a.repo).resolve()
    if not root.is_dir():
        print(f"Error: not a folder: {root}", file=sys.stderr)
        return 2
    top = _git(root, "rev-parse", "--show-toplevel")
    if top:
        root = Path(top).resolve()
    it = Init(root, Path(a.user_settings), local=a.local, dry=a.dry_run, profile=a.profile, rules_on_demand=a.rules_on_demand)
    if not it.preflight():
        print("\n".join(it.lines), file=sys.stderr)
        return 2
    if not a.no_index:
        it.indexes()
    it.git()
    it.claude_hooks()
    if a.rules_on_demand and not (root / ".agent-rules").is_dir():
        it.say("rules hook: it reads .agent-rules/ (Claude Code loads .claude/rules/ whole by itself); create it with "
               "`vetgate rules split --rules-dir .agent-rules --write`")
    it.mcp()
    it.skill()
    print(f"vetgate init {root}" + (" (dry run)" if a.dry_run else ""))
    print("\n".join("  " + l for l in it.lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
