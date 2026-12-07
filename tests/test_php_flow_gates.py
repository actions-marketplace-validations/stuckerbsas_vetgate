"""The speed gates of the PHP flow analyzers (build an analyzer only when the file has something it could report on)
must not change any finding: run the PHP fixtures and the public benchmark cases with every analyzer built up front
and compare with the normal run."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages.php import common, security  # noqa: E402


def _findings(path: Path):
    src = path.read_bytes()
    root = common.parser.parse(src).root_node
    out = security.analyze(root, src, path)
    return sorted((f["rule"], f["line"], f["severity"]) for f in out)


class FlowGateEquivalence(unittest.TestCase):
    def test_gates_do_not_change_findings(self):
        files = sorted((ROOT / "fixtures" / "php").glob("*.php"))
        files += sorted((ROOT / "benchmark" / "cases" / "php").rglob("*.php"))
        self.assertGreater(len(files), 100)
        normal = {f: _findings(f) for f in files}
        common.FLOW_EAGER = True
        try:
            for f in files:
                with self.subTest(file=f.name):
                    self.assertEqual(_findings(f), normal[f])
        finally:
            common.FLOW_EAGER = False


if __name__ == "__main__":
    unittest.main()


class DeepChain(unittest.TestCase):
    def test_long_fluent_chain_does_not_exhaust_the_stack(self):
        chain = "->node()" * 200
        src = f"<?php\nclass Cfg {{ public function node() {{ return $this; }} public function build() {{ return $this{chain}; }} }}\n".encode()
        root = common.parser.parse(src).root_node
        security.analyze(root, src, None)


class SelectAnyKey(unittest.TestCase):
    def test_select_star_collapses_the_composite(self):
        from vetgate.languages.php import taint
        got = taint._select({".a": ("x", False), ".b": ("y", True)}, "*")
        self.assertEqual(list(got), [""])
        self.assertTrue(got[""][1])
        self.assertEqual(taint._select({}, "*"), {})


SNIPPETS = {
    "cookie_positional": "<?php function f($v) { setcookie('session_id', $v, time() + 60, '/', '', false, false); }",
    "cookie_missing": "<?php function f($v) { setcookie('session_id', $v); session_set_cookie_params(3600); }",
    "cookie_variable_options": "<?php function f($v) { $o = ['path' => '/']; setcookie('sid', $v, $o); }",
    "xxe_int_flag": "<?php function f($x) { $d = new DOMDocument(); $d->loadXML($x, 2); simplexml_load_string($x, null, 16); }",
    "xxe_missing": "<?php function f($x) { simplexml_load_string($x); $d = new DOMDocument(); $d->loadXML($x); }",
    "xxe_named": "<?php function f($x) { $o = LIBXML_NOENT | LIBXML_NONET; simplexml_load_string($x, null, $o); }",
    "tls_int": "<?php function f($c) { curl_setopt($c, CURLOPT_SSL_VERIFYPEER, 0); curl_setopt($c, CURLOPT_SSL_VERIFYHOST, $GLOBALS['h']); }",
    "tls_missing": "<?php function f($http, $u) { return $http->get($u); }",
    "tls_array": "<?php function f($http, $u) { $o = ['verify' => false]; return $http->request('GET', $u, $o); }",
    "hash_literal": "<?php function f($p) { return hash('md5', $p); }",
    "hash_variable": "<?php function f($p) { $a = 'sha1'; return hash($a, $p); }",
    "cipher": "<?php function f($d, $k) { $c = 'des-ecb'; return openssl_encrypt($d, $c, $k); }",
    "creds": "<?php function f() { return new PDO('mysql:host=db', 'root', 'hunter2-prod-pass'); }",
}


class SnippetEquivalence(unittest.TestCase):
    def test_value_flow_gates_on_sink_shapes(self):
        from vetgate.languages.php import valueflow
        normal = {}
        for name, code in SNIPPETS.items():
            src = code.encode()
            normal[name] = sorted((f["rule"], f["line"]) for f in
                                  valueflow.analyze_values(common.parser.parse(src).root_node, src, code))
        common.FLOW_EAGER = True
        try:
            for name, code in SNIPPETS.items():
                src = code.encode()
                eager = sorted((f["rule"], f["line"]) for f in
                               valueflow.analyze_values(common.parser.parse(src).root_node, src, code))
                with self.subTest(snippet=name):
                    self.assertEqual(eager, normal[name])
        finally:
            common.FLOW_EAGER = False
