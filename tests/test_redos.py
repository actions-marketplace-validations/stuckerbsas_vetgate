"""Unit tests for the ReDoS pattern analyser (vetgate/redos.py)."""
import time
import unittest

from vetgate.redos import analyze, split_php_pattern

EXPONENTIAL = [
    r"^(a+)+$", r"^(\w+\s?)*$", r"^(a|a)*$", r"^(\d|\w)+$", r'^"(?:[^"\\]+|\\.)*"$',
    r"^(([-.]|_+)?[a-z0-9]+)*$", r"(\s*\w+)*$", r"^(a*)*b", r"^(\s|\n)*x", r"^(a|aa)+$", r"^([a-z]+\.?)+@",
    r"^[A-Za-z][A-Za-z0-9_]*(?:__[A-Za-z][A-Za-z0-9_]*)*$",    # `__` can sit inside the tail or start a new repeat
    r"^([0-9]+)+#",
]
POLYNOMIAL = [r"^.*.*x", r"^\d+\.?\d+$", r"^\s*\s*x", r"^[a-z]*[a-z0-9]*@",
              # unanchored leading repeat: every start position rescans the input
              r"^\s+|\s+$", r"\s*,\s*", r" *, *", r".*\.", r"aa*$", r"u*o"]
SAFE = [
    r"^(\d+\.)+$", r"^([a-z]+-)*$", r"^(\w+,)*$", r'(?:[^"\\]|\\.)*x', r"^[a-z0-9]+(?:-[a-z0-9]+)*$",
    r"(a+)+",                      # nothing after it can fail: the engine accepts early
    r"^(?:\w+\.)+\w+$", r"^\s*,\s*", r"^(.+\n)*$", r"\s+", r"\bfoo\s*bar", r"^[\w.+-]+@[\w-]+\.[\w.-]+$", r"^(\+|-)?\d+(\.\d+)?$",
    r"^\d{3}-\d{4}$", r"^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$",
    r"^(a|b)*$", r"^(foo|foobar)*$", r"^\s*(.*?)\s*$",
    r'<script\b[^<]*(?:(?!<\/script\b)<[^<]*)*<\/script\b[^>]*>',   # unrolled loop: linear
    r'''<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/script>''',   # quoted attribute values
    r"Ray ID:\s*(?:<[^>]+>|\s)*([a-f0-9]+)",
    r"^(\w+\s)+$", r"^(a+b+)*$",
]


class RedosAnalysisTests(unittest.TestCase):
    def test_exponential(self):
        for p in EXPONENTIAL:
            a = analyze(p, "pcre")
            self.assertIsNotNone(a, p)
            self.assertEqual(a.kind, "exponential", p)

    def test_polynomial(self):
        for p in POLYNOMIAL:
            a = analyze(p, "js")
            self.assertIsNotNone(a, p)
            self.assertEqual(a.kind, "polynomial", p)

    def test_safe(self):
        for p in SAFE:
            a = analyze(p, "pcre")
            self.assertIsNotNone(a, p)
            self.assertIsNone(a.kind, p)

    def test_non_backtracking_forms(self):
        self.assertIsNone(analyze(r"^(?>a+)+$", "pcre").kind)
        self.assertIsNone(analyze(r"^(a++)+$", "pcre").kind)
        self.assertIsNone(analyze(r"^(?>(\w+\s?))*$", "net").kind)

    def test_flags(self):
        self.assertEqual(analyze(r"^(a|A)*$", "js", "i").kind, "exponential")
        self.assertIsNone(analyze(r"^(a|A)*$", "js").kind)
        self.assertEqual(analyze("^( a+ )+ $", "pcre", "x").kind, "exponential")

    def test_unknown_is_not_vulnerable(self):
        for p in [r"(?(1)a|b)", r"(", r"[a-z", r"\Qa+\E", "", "(" * 40 + "a" + ")" * 40]:
            self.assertIsNone(analyze(p, "pcre"), p)

    def test_counts(self):
        a = analyze(r"^\d+$", "js")
        self.assertEqual((a.unbounded, a.quantified_group), (1, False))
        self.assertTrue(analyze(r"^(\d+\.)+$", "js").quantified_group)

    def test_php_delimiters(self):
        self.assertEqual(split_php_pattern("/^a+$/i"), ("^a+$", "i"))
        self.assertEqual(split_php_pattern("{^a+$}x"), ("^a+$", "x"))
        self.assertEqual(split_php_pattern("#a/b#"), ("a/b", ""))
        self.assertIsNone(split_php_pattern("abc"))

    def test_detector_stays_fast_on_hostile_patterns(self):
        hostile = ["(" * 5000 + "a" + ")+" * 5000, "(a+)+" * 400, "a*" * 3000, "(?:" * 1000, "[" * 3000,
                   "(a|b|c|d|e|f)*" * 100, "(\\w+\\s?)*" * 120]
        t0 = time.perf_counter()
        for p in hostile:
            analyze(p, "pcre")
            analyze(p, "js")
        self.assertLess(time.perf_counter() - t0, 3.0)


if __name__ == "__main__":
    unittest.main()
