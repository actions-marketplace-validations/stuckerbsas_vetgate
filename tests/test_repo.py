"""Repo-level helper checks (vetgate/repo.py)."""
from pathlib import Path

from vetgate.repo import analyze

BODY = """{
  const out = [];
  for (const x of items) {
    if (x.active) out.push(x.id);
  }
  out.sort((a, b) => a - b);
  const seen = new Set(out);
  if (seen.size !== out.length) throw new Error("duplicate ids");
  return out.filter((id) => id > 0).map((id) => String(id));
}
"""


def test_repo_helper_rules():
    files = [
        (Path("src/stringUtils.js"), "nodejs",
         ("function activeIds(items) " + BODY + "\nfunction deepClone(o) { return JSON.parse(JSON.stringify(o)); }\n"
          "function neverCalled() { return 1; }\n").encode()),
        (Path("src/orders.js"), "nodejs",
         ("function orderIds(items) " + BODY + "\nactiveIds([]); deepClone({});\n").encode()),
        (Path("src/BigHelpers.cs"), "csharp",
         ("public static class TextHelpers {\n" + "".join(f"  public static int H{i}() => {i};\n" for i in range(16))
          + "}\n").encode()),
    ]
    rules = {(Path(p).name, f["rule"]) for p, f in analyze(files)}
    assert ("orders.js", "DUPLICATE_HELPER") in rules
    assert ("stringUtils.js", "REINVENTED_STDLIB") in rules
    assert ("stringUtils.js", "UNUSED_HELPER") in rules
    assert ("BigHelpers.cs", "HELPER_GRAB_BAG") in rules
    assert ("stringUtils.js", "UNUSED_HELPER") in rules and not any(
        r == ("orders.js", "UNUSED_HELPER") for r in rules)
