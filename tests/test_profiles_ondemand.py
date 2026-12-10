"""6.5: `vetgate init --profile small|full`, the `simple` MCP tools, and rules on demand (`vetgate rules for`, rules hook)."""
import json
import subprocess
from pathlib import Path

from vetgate import init as I
from vetgate.graph.mcp import Server, tool_list
from vetgate.graph.store import Graph
from vetgate.rules import hook as H
from vetgate.rules import ondemand as O
from vetgate.rules import split as S

RULE = """---
paths:
  - "agent/**"
  - "sql/*.sql"
---
# Rules: Agent exec

Moved from CLAUDE.md by `vetgate rules split`. The rule's headline stays there:

> 2. **Agent exec:** the agent never runs dynamic commands.

    **Exception approved (2026-05-01) - printers:** `AddPrinterExecutor` may call `add_printer_port` with literal args.
    1. Only on `PrinterQueue` hosts.

    **Nothing else widens.**

    **Exception approved (2026-06-01) - restore:** `RestoreExecutor` restores a row of `deleted_objects`.

    **Exception approved (2026-07-01) - reboot:** `RebootPlanner` reboots in the window only.
"""


def _repo(tmp_path: Path, rdir: str = ".agent-rules") -> Path:
    r = tmp_path / "repo"
    (r / "agent" / "printers").mkdir(parents=True)
    (r / "agent" / "ad").mkdir(parents=True)
    (r / "web").mkdir()
    (r / "agent" / "printers" / "AddPrinterExecutor.cs").write_text("class AddPrinterExecutor { void add_printer_port() {} }\n")
    (r / "agent" / "printers" / "PrinterQueue.cs").write_text("class PrinterQueue {}\n")
    (r / "agent" / "ad" / "RestoreExecutor.cs").write_text("class RestoreExecutor { string t = \"deleted_objects\"; }\n")
    (r / "agent" / "ad" / "Other.cs").write_text("class Other {}\n")
    (r / "web" / "page.ts").write_text("export const RestoreExecutor = 1;\n")
    (r / rdir).mkdir(parents=True)
    (r / rdir / "rule-2-agent-exec.md").write_text(RULE, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    return r


def test_traps_split_on_bold_titles_and_keep_emphasis_inside():
    globs, body = O.frontmatter(RULE)
    assert globs == ["agent/**", "sql/*.sql"]
    title, traps = O.split_traps(body)
    assert title == "Rules: Agent exec"
    assert [t.title for t in traps] == ["Exception approved (2026-05-01) - printers", "Exception approved (2026-06-01) - restore",
                                        "Exception approved (2026-07-01) - reboot"]
    assert "Nothing else widens" in traps[0].text and "1. Only on" in traps[0].text
    assert "never runs dynamic" not in "".join(t.text for t in traps)     # the headline stays in CLAUDE.md, not repeated


def test_glob_rx():
    assert O.matches(["agent/**"], "agent/a/b.cs") and not O.matches(["agent/**"], "web/agent.cs")
    assert O.matches(["sql/*.sql"], "sql/1.sql") and not O.matches(["sql/*.sql"], "sql/x/1.sql")
    assert O.matches(["**/*Purge*"], "a/b/DataPurge.cs") and O.matches(["**/*Purge*"], "Purge.cs")
    assert O.matches(["src/*.{ts,tsx}"], "src/a.tsx")


def test_for_file_gives_only_the_traps_of_that_file_or_folder(tmp_path):
    r = _repo(tmp_path)
    rules = O.build(r, ".agent-rules")
    res = O.for_file(rules, "agent/printers/AddPrinterExecutor.cs", 3)
    (rule, traps, n), = res
    assert n == 3 and [t.title[-8:] for _, t in traps] == ["printers"]
    res = O.for_file(rules, "agent/ad/Other.cs", 3)              # names nothing, but its folder holds RestoreExecutor
    assert [t.title[-7:] for _, t in res[0][1]] == ["restore"]
    assert O.for_file(rules, "web/page.ts", 3) == []                # names RestoreExecutor, but outside the rule's paths
    out = O.render(O.for_file(rules, "agent/printers/AddPrinterExecutor.cs", 3), "agent/printers/AddPrinterExecutor.cs")
    assert "AddPrinterExecutor" in out and "RebootPlanner" not in out and "--all" in out
    assert len(O.for_file(rules, "agent/ad/Other.cs", 0)[0][1]) >= 1


def test_index_cache_rebuilds_when_a_rule_changes(tmp_path):
    r = _repo(tmp_path)
    a = O.load_index(r, ".agent-rules")
    assert (r / ".vetgate" / "rules-index.json").is_file()
    b = O.load_index(r, ".agent-rules")
    assert [t.files for t in a[0].traps] == [t.files for t in b[0].traps]
    p = r / ".agent-rules" / "rule-2-agent-exec.md"
    p.write_text(RULE + "\n    **Exception approved (2026-08-01) - new:** `PrinterQueue` only.\n", encoding="utf-8")
    assert len(O.load_index(r, ".agent-rules")[0].traps) == 4


def test_hook_adds_each_trap_once_per_session_and_is_silent_for_claude_rules(tmp_path, monkeypatch):
    r = _repo(tmp_path)
    f = r / "agent" / "printers" / "AddPrinterExecutor.cs"
    pay = {"tool_name": "Edit", "tool_input": {"file_path": str(f)}, "session_id": "s1", "cwd": str(r)}
    spawned = []
    monkeypatch.setattr(H, "_build_in_background", spawned.append)
    assert H.context_for(pay) == "" and spawned == [r]                # no index yet: built in the background, silent now
    O.load_index(r, ".agent-rules")
    first = H.context_for(pay)
    assert "AddPrinterExecutor" in first and "RebootPlanner" not in first
    assert H.context_for(pay) == ""                                   # same trap, same session: not again
    assert "AddPrinterExecutor" in H.context_for({**pay, "session_id": "s2"})
    assert H.context_for({**pay, "tool_name": "Bash"}) == ""
    c = _repo(tmp_path / "c", rdir=".claude/rules")                    # Claude Code loads these whole: no copy
    pay = {"tool_name": "Read", "tool_input": {"file_path": str(c / "agent" / "printers" / "AddPrinterExecutor.cs")}, "session_id": "s", "cwd": str(c)}
    assert H.context_for(pay) == ""


def test_rules_cli_for(tmp_path, capsys):
    from vetgate.rules.cli import main
    r = _repo(tmp_path)
    assert main(["for", "agent/ad/RestoreExecutor.cs", "--root", str(r), "--no-cache"]) == 0
    out = capsys.readouterr().out
    assert "RestoreExecutor" in out and "AddPrinterExecutor" not in out
    assert main(["for", "web/page.ts", "--root", str(r), "--no-cache"]) == 0
    assert "no rule" in capsys.readouterr().out


def test_split_pointer_wording_depends_on_folder():
    assert "loads by itself" in S._how(".claude/rules")
    assert "vetgate rules for" in S._how(".agent-rules")


# ------------------------------------------------------------------ profiles

def _graph_repo(path: Path) -> Path:
    (path / "src").mkdir(parents=True)
    (path / "src" / "Kettle.cs").write_text("namespace App;\npublic class Kettle { public void Boil() { } }\n"
                                            "public class Cup { public void Fill() { new Kettle().Boil(); } }\n", encoding="utf-8")
    g = Graph(path)
    g.update()
    g.close()
    return path


def test_simple_tools_list_and_calls(tmp_path):
    names = [t["name"] for t in tool_list("simple")]
    assert names == ["find_definition", "who_calls", "table_schema", "affected_tests"]
    assert all(list(t["inputSchema"]["properties"]) == t["inputSchema"]["required"] for t in tool_list("simple"))
    srv = Server(root=str(_graph_repo(tmp_path / "r")), split="simple")
    out, bad = srv.call("find_definition", {"name": "Kettle"})
    assert not bad and "Kettle.cs" in out
    out, bad = srv.call("who_calls", {"name": "Boil"})
    assert not bad and "Fill" in out
    out, bad = srv.call("graph", {"cmd": "where", "target": "Kettle"})
    assert bad and "unknown tool" in out
    assert [t["name"] for t in tool_list(False)] == ["graph"]                 # default unchanged


def _init(root, tmp_path, *extra):
    return I.main([str(root), "--user-settings", str(tmp_path / "user.json"), "--no-index", *extra])


def test_init_profiles(tmp_path, capsys):
    a = tmp_path / "a"
    a.mkdir()
    subprocess.run(["git", "init", "-q", str(a)], check=True)
    assert _init(a, tmp_path) == 0
    default = ((a / ".mcp.json").read_bytes(), (a / ".claude" / "skills" / "vetgate" / "SKILL.md").read_bytes())
    b = tmp_path / "b"
    b.mkdir()
    subprocess.run(["git", "init", "-q", str(b)], check=True)
    assert _init(b, tmp_path, "--profile", "full") == 0
    assert ((b / ".mcp.json").read_bytes(), (b / ".claude" / "skills" / "vetgate" / "SKILL.md").read_bytes()) == default
    c = tmp_path / "c"
    c.mkdir()
    subprocess.run(["git", "init", "-q", str(c)], check=True)
    assert _init(c, tmp_path, "--profile", "small", "--rules-on-demand") == 0
    m = json.loads((c / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["vetgate"]
    assert m["args"][-2:] == ["--tools", "simple"]
    skill = (c / ".claude" / "skills" / "vetgate" / "SKILL.md").read_text(encoding="utf-8")
    assert "find_definition" in skill and "{VG}" not in skill and "callers X" not in skill
    pre = [h["command"] for g in json.loads((c / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert any("rules_on_demand" in x or "vetgate.rules.hook" in x for x in pre)
    assert "agent-rules" in capsys.readouterr().out
    assert _init(a, tmp_path, "--profile", "small") == 0                      # full entry already there: said, not rewritten
    assert "does not match --profile small" in capsys.readouterr().out
    pre_a = json.loads((a / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
    assert not any("rules" in h["command"] for g in pre_a for h in g["hooks"])   # no hook without the flag
