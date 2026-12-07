import subprocess
from pathlib import Path

from vetgate.rules import split as S

DETAIL = "\n".join(
    f"   **Exception {i} (approved):** `do_thing_{i % 3}` runs only in `AgentRunner` with literal args, "
    f"audited via `write_audit_row`. " + "Padding text to make the rule large. " * 8
    for i in range(12)
)

CLAUDE = f"""# Project

## Rules

1. **Small rule:** keep it short.

2. **Agent exec:** the agent never runs dynamic commands.

{DETAIL}

3. **Other small rule:** also short.

## Layout

Nothing here.
"""


def _repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "agent").mkdir(parents=True)
    (r / "web").mkdir()
    (r / "agent" / "runner.py").write_text("class AgentRunner:\n    def do_thing_0(self): write_audit_row()\n")
    (r / "agent" / "actions.py").write_text("ACTIONS = ['do_thing_1', 'do_thing_2']\n")
    for i in range(10):
        (r / "web" / f"page{i}.py").write_text(f"def page{i}(): return {i}\n")
    (r / "CLAUDE.md").write_text(CLAUDE, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(r)], check=True)
    return r


def test_parse_units_items_and_sections():
    _, units = S.parse_units(CLAUDE)
    kinds = [(u.kind, u.section) for u in units]
    assert kinds.count(("item", "Rules")) == 3
    assert ("section", "Layout") in kinds
    big = [u for u in units if "Agent exec" in u.headline][0]
    assert big.headline.startswith("2. **Agent exec:**")
    assert "Exception 0" in big.detail and not big.detail.startswith(" ")


def test_plan_splits_large_rule_with_narrow_paths(tmp_path):
    r = _repo(tmp_path)
    p = S.plan(r / "CLAUDE.md", r, min_bytes=1000)
    big = [u for u in p.units if u.decision == "split"]
    assert len(big) == 1
    u = big[0]
    assert u.slug == "rule-2-agent-exec"
    assert set(u.files) == {"agent/runner.py", "agent/actions.py"}
    assert all(not g.startswith("web/") for g in u.globs)
    assert p.after < p.before / 2


def test_render_keeps_headline_and_pointer(tmp_path):
    r = _repo(tmp_path)
    p = S.plan(r / "CLAUDE.md", r, min_bytes=1000)
    md = S.render_claude_md(p)
    assert "2. **Agent exec:** the agent never runs dynamic commands." in md
    assert "`.claude/rules/rule-2-agent-exec.md`" in md
    assert "Exception 3" not in md
    assert "3. **Other small rule:**" in md and "## Layout" in md
    # idempotent: a second plan over the slim file moves nothing
    (r / "CLAUDE.md").write_text(md, encoding="utf-8")
    assert not [u for u in S.plan(r / "CLAUDE.md", r, min_bytes=1000).units if u.decision == "split"]


def test_apply_writes_rule_file_with_paths(tmp_path):
    r = _repo(tmp_path)
    p = S.plan(r / "CLAUDE.md", r, min_bytes=1000)
    out = tmp_path / "out"
    S.apply(p, out)
    rf = (out / ".claude" / "rules" / "rule-2-agent-exec.md").read_text(encoding="utf-8")
    assert rf.startswith("---\npaths:\n")
    assert '"agent/' in rf and "Exception 11" in rf
    assert (r / "CLAUDE.md").read_text(encoding="utf-8") == CLAUDE   # --out never touches the source


def test_broad_rule_stays_inline(tmp_path):
    r = _repo(tmp_path)
    for i in range(10):
        (r / "web" / f"page{i}.py").write_text("AgentRunner(); write_audit_row()\n")
    p = S.plan(r / "CLAUDE.md", r, min_bytes=1000, max_cover=0.25)
    u = [u for u in p.units if "Agent exec" in u.headline][0]
    assert u.decision.startswith("kept")


def test_compact_globs_folds_dense_directories():
    files = [f"a/x{i}.py" for i in range(4)] + ["b/y.py", "b/z.py", "c/w.py"]
    assert S.compact_globs({"a/x0.py", "a/x1.py", "a/x2.py", "b/y.py"}, files) == ["a/**", "b/y.py"]
