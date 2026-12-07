"""A hand-decoded JWT payload is high only for a request token whose claims decide identity; otherwise low."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages.php import common, security  # noqa: E402


def sev(code: str):
    src = code.encode()
    return sorted((f["line"], f["severity"]) for f in security.analyze(common.parser.parse(src).root_node, src, None)
                  if f["rule"] == "JWT_VALIDATION_DISABLED")


class JwtManual(unittest.TestCase):
    def test_request_token_identity_claims_is_high(self):
        code = "<?php function f($request, $users) { $p = explode('.', $request->bearerToken()); " \
               "$c = json_decode(base64_decode($p[1]), true); return $users->find($c['sub']); }"
        self.assertEqual(sev(code), [(1, "high")])

    def test_unknown_origin_jti_only_is_low(self):
        code = "<?php function f(string $t) { $p = explode('.', $t); $c = json_decode(base64_decode($p[1]), true); " \
               "return $c['jti'] ?? null; }"
        self.assertEqual(sev(code), [(1, "low")])

    def test_helper_called_with_request_token_and_identity_use_is_high(self):
        code = ("<?php class A { function auth($request) { $c = $this->claims(substr($request->getHeaderLine('Authorization'), 7)); "
                "return $c['sub']; } private function claims(string $t) { $p = explode('.', $t); "
                "return json_decode(base64_decode($p[1]), true); } }")
        self.assertEqual([s for _, s in sev(code)], ["high"])


if __name__ == "__main__":
    unittest.main()
