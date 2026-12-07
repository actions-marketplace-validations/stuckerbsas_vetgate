"""An empty answer re-scans first: a symbol in a file created or edited after the last update is found without `update`."""
import os
import time

from vetgate.graph.cli import main as gmain
from vetgate.graph import fresh
from vetgate.graph.store import Graph


def run(capsys, *argv):
    assert gmain(list(argv)) == 0
    return capsys.readouterr().out


def built(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src/Kettle.cs").write_text("namespace App;\npublic class Kettle { public void Boil() { } }\n", encoding="utf-8")
    g = Graph(tmp_path)
    g.update()
    g.close()
    return tmp_path


def test_new_file_and_new_method_are_found_without_update(tmp_path, capsys):
    r = str(built(tmp_path))
    (tmp_path / "src/Lantern.cs").write_text("namespace App;\npublic class Lantern { public void Glow() { } }\n", encoding="utf-8")
    out = run(capsys, "where", "Lantern.Glow", "--root", r)
    assert "Lantern.cs" in out and "none" not in out
    k = tmp_path / "src/Kettle.cs"
    k.write_text("namespace App;\npublic class Kettle { public void Boil() { } public void Pour() { } }\n", encoding="utf-8")
    os.utime(k, ns=(time.time_ns(), time.time_ns() + 10**9))
    assert "Kettle.cs" in run(capsys, "where", "Kettle.Pour", "--root", r)


def test_truly_missing_stays_none_and_no_fresh_skips_the_scan(tmp_path, capsys, monkeypatch):
    r = str(built(tmp_path))
    assert run(capsys, "where", "Nothing.Here", "--root", r).lstrip().startswith("none")
    (tmp_path / "src/Lantern.cs").write_text("namespace App;\npublic class Lantern { }\n", encoding="utf-8")
    assert run(capsys, "where", "Lantern", "--root", r, "--no-fresh").lstrip().startswith("none")


def test_too_many_changes_says_stale_instead_of_reindexing(tmp_path, capsys, monkeypatch):
    r = str(built(tmp_path))
    monkeypatch.setattr(fresh, "MAX_REFRESH", 1)
    for n in ("A1", "A2"):
        (tmp_path / f"src/{n}.cs").write_text(f"namespace App;\npublic class {n} {{ }}\n", encoding="utf-8")
    out = run(capsys, "where", "Lantern", "--root", r)
    assert out.lstrip().startswith("none") and "!stale 2 files changed" in out
