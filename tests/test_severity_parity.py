"""Baseline rules keep the same severity across language packs (docs/rules/baseline.md)."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.core import finalize  # noqa: E402

HIGH_RULES = ("HARDCODED_SECRET", "CORS_PERMISSIVE", "JWT_VALIDATION_DISABLED", "CERT_VALIDATION_DISABLED")


def severities(lang_name: str) -> dict[str, set[str]]:
    lang = languages.get(lang_name)
    out: dict[str, set[str]] = {}
    for fx in sorted((ROOT / "fixtures" / lang_name).glob("*_fixture.*")):
        if fx.suffix.lower() not in lang.EXTENSIONS:
            continue
        src = fx.read_bytes()
        findings, _ = lang.analyze(fx, src, ["security"], {})
        for f in finalize(fx, findings, "low", src):
            if f["rule"] in HIGH_RULES:
                out.setdefault(f["rule"], set()).add(f["severity"])
    return out


class SeverityParityTests(unittest.TestCase):
    def test_secret_tls_jwt_cors_are_high_in_every_code_pack(self):
        for name in ("csharp", "nodejs", "php"):
            sev = severities(name)
            for rule in HIGH_RULES:
                with self.subTest(lang=name, rule=rule):
                    self.assertIn("high", sev.get(rule, set()))
                    self.assertNotIn("medium", sev.get(rule, set()))  # low only behind a dev / config switch


if __name__ == "__main__":
    unittest.main()
