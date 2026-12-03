"""False-positive fixes from the external calibration run (docs/calibration.md). Each case pairs the pattern that
was wrongly reported with a close variant that must still be reported. All code is synthetic."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.core import finalize  # noqa: E402
from vetgate.languages import config  # noqa: E402
from vetgate.languages.db import analyze as db_analyze  # noqa: E402

# Assembled at runtime so no provider-format token is committed.
FAKE_SK = "sk-" + "proj-" + "a1b2c3d4e5" * 4


def scan(name: str, code: str, focuses=("security",)) -> list[tuple[int, str, str]]:
    path = Path(name)
    lang = languages.for_path(path)
    src = code.encode("utf-8")
    findings, _ = lang.analyze(path, src, list(focuses), {})
    return [(f["line"], f["rule"], f["severity"]) for f in finalize(path, findings, "low", src)]


def rules(name: str, code: str, focuses=("security",)) -> set[str]:
    return {r for _, r, _ in scan(name, code, focuses)}


def config_kinds(name: str, text: str) -> list[tuple[int, str]]:
    return [(line, sev) for line, _, _, sev in config.scan_text(Path(name), text)]


class SecretPatternTests(unittest.TestCase):
    def test_sk_inside_identifiers_is_not_a_key(self):
        js = ("import { maskRecipientTokensForDocument } from '../../utils/mask-recipient-tokens-for-document';\n"
              "export const el = <div className=\"shop-task-dashboard__container-section\" />;\n"
              "export { SLOT } from './task-list-completion-slot';\n")
        self.assertNotIn("HARDCODED_SECRET", rules("view.tsx", js))
        cs = 'class A { const string Css = "desk-0123456789abcdefghijklmnop"; }\n'
        self.assertNotIn("HARDCODED_SECRET", rules("A.cs", cs))

    def test_standalone_key_still_reported(self):
        self.assertIn("HARDCODED_SECRET", rules("client.ts", f"const client = new OpenAI({{ apiKey: '{FAKE_SK}' }});\n"))
        cs_key = "sk-" + "a1b2c3d4e5" * 3
        self.assertIn("HARDCODED_SECRET", rules("A.cs", f'class A {{ const string K = "{cs_key}"; }}\n'))

    def test_php_page_object_selectors(self):
        php = ("<?php\nclass LoginPage {\n  protected function getDefinedElements(): array {\n"
               "    return ['password' => '[data-test-login-password]', 'secret_key' => '#admin-form-secret-key'];\n"
               "  }\n}\n")
        self.assertNotIn("HARDCODED_SECRET", rules("LoginPage.php", php))
        self.assertIn("HARDCODED_SECRET", rules("conf.php", "<?php\n$config = ['password' => 'Tr0ub4dor-77x'];\n"))

    def test_js_selector_map(self):
        self.assertNotIn("HARDCODED_SECRET", rules("page.js", "const sel = { password: '[data-test-password-1]' };\n"))


class ConfigSecretTests(unittest.TestCase):
    def test_key_file_paths_are_not_secrets(self):
        env = ("JWT_SECRET_KEY=%kernel.project_dir%/config/jwt/private.pem\n"
               "TLS_PRIVATE_KEY=certs/server-01.key\n"
               "APP_SECRET=9f8e7d6c5b4a39281706\n")
        self.assertEqual(config_kinds(".env", env), [(3, "medium")])

    def test_passphrase_is_sensitive(self):
        self.assertEqual(config_kinds(".env", "JWT_PASSPHRASE=4c1d9e7a0b3f5e2d8a6c\n"), [(1, "medium")])


class CSharpTests(unittest.TestCase):
    def test_sdk_service_get_by_id_is_not_ssrf(self):
        cs = ("var app = WebApplication.Create();\n"
              "app.MapGet(\"checkout-session\", async (string sessionId) =>\n{\n"
              "    var service = new SessionService();\n"
              "    var session = await service.GetAsync(sessionId);\n"
              "    return Results.Ok(session);\n});\n")
        self.assertNotIn("SSRF", rules("Program.cs", cs))

    def test_injected_manager_get_by_id_is_not_ssrf(self):
        cs = ("using System.Net.Http;\n"
              "public class AdminController : Controller {\n"
              "  private readonly IContentManager _contentManager;\n"
              "  public AdminController(IContentManager contentManager) { _contentManager = contentManager; }\n"
              "  [HttpGet]\n"
              "  public async Task<IActionResult> Edit(string contentItemId) {\n"
              "    var item = await _contentManager.GetAsync(contentItemId);\n    return View(item); }\n}\n")
        self.assertNotIn("SSRF", rules("AdminController.cs", cs))

    def test_primary_constructor_store_is_not_ssrf(self):
        cs = ("using System.Net.Http;\n"
              "public class P(IStore store) : Controller {\n"
              "  [HttpPost]\n"
              "  public async Task<IActionResult> Del(string id) { await store.DeleteAsync(id); return Ok(); }\n}\n")
        self.assertNotIn("SSRF", rules("P.cs", cs))

    def test_injected_http_client_field_still_ssrf(self):
        cs = ("using System.Net.Http;\n"
              "public class FetchController : Controller {\n"
              "  private readonly HttpClient _http;\n"
              "  public FetchController(HttpClient http) { _http = http; }\n"
              "  [HttpGet]\n"
              "  public async Task<IActionResult> Get(string target) {\n"
              "    var r = await _http.GetAsync(target);\n    return Ok(r); }\n}\n")
        self.assertIn("SSRF", rules("FetchController.cs", cs))

    def test_injected_manager_with_url_argument_still_ssrf(self):
        cs = ("using System.Net.Http;\n"
              "public class C : Controller {\n"
              "  private readonly IFetcher _fetcher;\n"
              "  [HttpGet]\n"
              "  public async Task<IActionResult> Go(string url) {\n"
              "    var r = await _fetcher.GetAsync(url);\n    return Ok(r); }\n}\n")
        self.assertIn("SSRF", rules("C.cs", cs))

    def test_link_id_argument_is_an_id_not_a_url(self):
        cs = ("using System.Net.Http;\n"
              "public class L : Controller {\n"
              "  private readonly ISharedLinkManager _links;\n"
              "  [HttpGet]\n"
              "  public async Task<IActionResult> Show(string linkId) {\n"
              "    var r = await _links.GetAsync(linkId);\n    return Ok(r); }\n}\n")
        self.assertNotIn("SSRF", rules("L.cs", cs))

    def test_http_client_get_still_ssrf(self):
        cs = ("var app = WebApplication.Create();\n"
              "app.MapGet(\"fetch\", async (string url) =>\n{\n"
              "    var client = new HttpClient();\n"
              "    var body = await client.GetAsync(url);\n"
              "    return Results.Ok(body);\n});\n")
        self.assertIn("SSRF", rules("Program.cs", cs))

    def test_binary_formatter_serialize_only(self):
        cs = ("using System.Runtime.Serialization.Formatters.Binary;\nclass P {\n"
              "  byte[] Write(object v) { using var ms = new System.IO.MemoryStream();\n"
              "    BinaryFormatter bf = new BinaryFormatter();\n    bf.Serialize(ms, v);\n    return ms.ToArray(); }\n"
              "  void Write2(System.IO.Stream s, object v) { (new BinaryFormatter()).Serialize(s, v); }\n"
              "  object Read(byte[] b) { return (new BinaryFormatter()).Deserialize(new System.IO.MemoryStream(b)); }\n"
              "}\n")
        found = [(ln, r) for ln, r, _ in scan("P.cs", cs) if r == "INSECURE_DESERIALIZATION"]
        self.assertEqual(found, [(8, "INSECURE_DESERIALIZATION")])

    def test_literal_only_helper_in_sql(self):
        cs = ("class R {\n"
              "  static string Clause(int opt) { switch (opt) { case 1: return \" AND a='1' \"; default: return \" \"; } }\n"
              "  void Run(SqliteCommand cmd, int opt) {\n"
              "    cmd.CommandText = \"SELECT COUNT(*) FROM t WHERE x = 1\" + Clause(opt);\n    cmd.ExecuteNonQuery();\n  }\n"
              "  void Run2(SqliteCommand cmd, string name) {\n"
              "    cmd.CommandText = \"SELECT COUNT(*) FROM t WHERE n = '\" + name + \"'\";\n    cmd.ExecuteNonQuery();\n  }\n}\n")
        self.assertEqual([ln for ln, r, _ in scan("R.cs", cs) if r == "SQL_INJ"], [8])


class MissTests(unittest.TestCase):
    """Misses found on the intentionally vulnerable apps."""

    def test_ef_fromsql_with_built_string(self):
        cs = ("public class P : Controller {\n  [HttpGet(\"search\")]\n  public IActionResult Search(string keyword) {\n"
              "    var query = $\"SELECT * FROM Products WHERE name LIKE '%{keyword}%'\";\n"
              "    return Ok(_context.Products.FromSql(query).ToList());\n  }\n"
              "  public IActionResult Safe(string keyword) {\n"
              "    return Ok(_context.Products.FromSql($\"SELECT * FROM Products WHERE name = {keyword}\").ToList());\n"
              "  }\n}\n")
        self.assertEqual([ln for ln, r, _ in scan("P.cs", cs) if r == "SQL_INJ"], [5])

    def test_ado_adapter_and_command_constructors(self):
        cs = ("class Db {\n  public bool Login(string email) {\n"
              "    string sql = \"select * from CustomerLogin where email = '\" + email + \"';\";\n"
              "    var da = new MySqlDataAdapter(sql, connection);\n"
              "    var cmd = new NpgsqlCommand(\"select * from t where id = \" + email, connection);\n"
              "    var ok = new MySqlCommand(\"select * from t where id = @id\", connection);\n    return true;\n  }\n}\n")
        self.assertEqual([ln for ln, r, _ in scan("Db.cs", cs) if r == "SQL_INJ"], [4, 5])

    def test_node_hmac_literal_key_and_crlf_pem(self):
        js = ("import crypto from 'crypto'\n"
              "export const hmac = (d) => crypto.createHmac('sha256', 'q7Zt9xR2mK4vB8nW3pL6').update(d).digest('hex')\n"
              "export const ok = (d) => crypto.createHmac('sha256', process.env.HMAC_KEY).update(d).digest('hex')\n"
              "const pk = '-----BEGIN RSA PRIVATE KEY-----\\r\\n" + "QUJD" * 12 + "\\r\\n-----END RSA PRIVATE KEY-----'\n")
        self.assertEqual(sorted(ln for ln, r, _ in scan("k.ts", js) if r == "HARDCODED_SECRET"), [2, 4])


class NodeTaintTests(unittest.TestCase):
    def test_logical_or_keeps_request_taint(self):
        js = ("export function login () {\n  return (req, res) => {\n"
              "    models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}'`)\n  }\n}\n")
        self.assertIn(("SQL_INJ", "high"), {(r, s) for _, r, s in scan("login.ts", js)})

    def test_allowlisted_ternary_is_clean(self):
        js = ("import fs from 'fs'\nexport function up () {\n  return (req, res) => {\n"
              "    const url = req.body.imageUrl\n"
              "    const ext = ['jpg', 'png'].includes(url.split('.').pop()) ? url.split('.').pop() : 'jpg'\n"
              "    fs.createWriteStream(`uploads/${req.user.id}.${ext}`)\n"
              "    fs.createWriteStream(`uploads/${url.split('/').pop()}`)\n  }\n}\n")
        self.assertEqual([ln for ln, r, _ in scan("up.ts", js) if r == "PATH_TRAVERSAL"], [7])


class PhpTests(unittest.TestCase):
    def test_array_rand_key_and_shuffle_of_display_items(self):
        php = ("<?php\nfunction scan_token($items) {\n  $randomKey = array_rand($items);\n"
               "  $candidates = [1, 2, 3];\n  shuffle($candidates);\n  return $items[$randomKey];\n}\n"
               "function reset_link() {\n  $chars = str_split('abcdef0123456789');\n  shuffle($chars);\n"
               "  $token = uniqid();\n  return $token;\n}\n")
        self.assertEqual([ln for ln, r, _ in scan("t.php", php) if r == "INSECURE_RANDOM"], [10, 11])

    def test_symfony_routing_attributes_are_not_request_input(self):
        php = ("<?php\nuse Symfony\\Component\\HttpFoundation\\RedirectResponse;\nclass A {\n"
               "  public function __invoke(Request $request) {\n"
               "    $attributes = $request->attributes->get('_sylius', []);\n"
               "    $redirect = $attributes['redirect'] ?? 'login';\n"
               "    return new RedirectResponse($redirect);\n  }\n"
               "  public function back(Request $request) {\n"
               "    return new RedirectResponse($request->query->get('next'));\n  }\n}\n")
        self.assertEqual([ln for ln, r, _ in scan("A.php", php) if r == "OPEN_REDIRECT"], [10])


class CouponTests(unittest.TestCase):
    def test_reward_points_entry_is_not_a_coupon(self):
        cs = ("public class OrderTotals {\n"
              "  public async Task Recalc(Order order, decimal amount) {\n"
              "    var entry = await _points.GetHistoryEntryByIdAsync(order.RedeemedRewardPointsEntryId ?? 0);\n"
              "    if (amount != entry.UsedAmount) {\n      entry.UsedAmount = amount;\n"
              "      await _points.UpdateAsync(entry);\n    }\n  }\n"
              "  public async Task Apply(string code) {\n"
              "    var coupon = await _db.Coupons.FirstAsync(c => c.Code == code);\n"
              "    if (coupon.Used) throw new InvalidOperationException();\n"
              "    coupon.Used = true;\n    await _db.SaveChangesAsync();\n  }\n}\n")
        self.assertEqual([(ln, s) for ln, r, s in scan("OrderTotals.cs", cs) if r == "COUPON_REUSE_RACE"],
                         [(12, "medium")])

    def test_per_customer_limit_counts_as_per_user_check(self):
        php = ("<?php\nclass UsageModifier {\n"
               "  public function increment($order): void {\n"
               "    $promotionCoupon = $order->getPromotionCoupon();\n"
               "    if (null !== $promotionCoupon && $promotionCoupon->isTrackUsage()) {\n"
               "      $promotionCoupon->incrementUsed();\n    }\n  }\n"
               "  public function redeem($code): void {\n"
               "    $coupon = $this->repo->findOneBy(['code' => $code]);\n"
               "    $this->assertPerCustomerCouponUsageLimitNotReached($coupon);\n"
               "    if ($coupon->getUsed() >= $coupon->getUsageLimit()) { return; }\n"
               "    $coupon->used++;\n  }\n}\n")
        found = {(ln, s) for ln, r, s in scan("UsageModifier.php", php) if r == "COUPON_REUSE_RACE"}
        self.assertIn((6, "medium"), found)                 # kept: the usage limit is checked elsewhere, unlocked
        self.assertIn((13, "medium"), found)                # still a check-then-update without a lock
        self.assertNotIn((13, "low"), found)                # per-customer limit is checked


class QualityTests(unittest.TestCase):
    def test_overload_and_cast_are_not_self_recursion(self):
        cs = ("class V {\n"
              "  public override bool Equals(object obj) { return Equals(obj as V); }\n"
              "  public bool Equals(V other) { return other != null; }\n"
              "  public int Depth(Node n) { return n == null ? 0 : 1 + Depth(n.Child); }\n"
              "  public void Load(object p) { Load((Plugin)p, true); }\n"
              "}\n")
        found = [ln for ln, r, _ in scan("V.cs", cs, ("quality",)) if r == "SELF_RECURSION"]
        self.assertEqual(found, [4])


class EnvFileTests(unittest.TestCase):
    def test_symlink_stub_is_not_an_env_file(self):
        from vetgate import envfiles
        with tempfile.TemporaryDirectory() as d:
            stub = Path(d) / "sub" / ".env"
            stub.parent.mkdir()
            stub.write_text("../.env", encoding="utf-8")
            self.assertIsNone(envfiles.secret_level(stub, "env"))
            real = Path(d) / ".env"
            real.write_text("API_TOKEN=9f8e7d6c5b4a39281706\n", encoding="utf-8")
            self.assertEqual(envfiles.secret_level(real, "env"), "medium")


class VendoredCodeTests(unittest.TestCase):
    def test_vendored_paths_skipped_below_a_scanned_dir_only(self):
        from vetgate.core import expand_targets, is_vendored, keep_file
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            rels = ["src/app.js", "wwwroot/lib/jq/jq.js", "Web/wwwroot/lib_npm/x/x.js", "lib/packages/p/p.js",
                    "third_party/a.js", "pkg/ThirdParty/b.js", "src/app.min.js", "src/app.bundle.js",
                    "lib/own.js", "wwwroot/js/site.js", "packages/lib/c.js", "Views/Vendor/list.js", "vendor/v.js"]
            for r in rels:
                (d / r).parent.mkdir(parents=True, exist_ok=True)
                (d / r).write_text("x\n", encoding="utf-8")
            got = {f.relative_to(d).as_posix() for f in expand_targets([d], {".js"})}
            self.assertEqual(got, {"src/app.js", "lib/own.js", "wwwroot/js/site.js", "packages/lib/c.js",
                                   "Views/Vendor/list.js"})  # domain folder, not vendored code
            # an explicit file or a directory target inside a vendored folder is still scanned
            vend = d / "third_party" / "a.js"
            self.assertEqual(expand_targets([vend], {".js"}), [vend])
            self.assertEqual(expand_targets([d / "wwwroot" / "lib"], {".js"}), [d / "wwwroot" / "lib" / "jq" / "jq.js"])
            self.assertTrue(keep_file(vend, True, False, lambda p: False, listed=True, base=d))
            # --diff / --files-from lists: judged relative to the repo
            self.assertFalse(keep_file(vend, False, False, lambda p: False, listed=True, base=d))
            self.assertTrue(keep_file(d / "src" / "app.js", False, False, lambda p: False, listed=True, base=d))
        self.assertFalse(is_vendored(("lib",)) or is_vendored(("wwwroot",)))


if __name__ == "__main__":
    unittest.main()


def _cert_sev(code: str) -> list[str]:
    from pathlib import Path
    from vetgate import languages
    p = Path("t.ts")
    fs, _ = languages.for_path(p).analyze(p, code.encode(), ["security"], {})
    return [f["severity"] for f in fs if f["rule"] == "CERT_VALIDATION_DISABLED"]


def test_reject_unauthorized_behind_user_opt_in_is_low():
    assert _cert_sev("function f(c){ if (c.allowUnauthorizedCerts === true) { return { ssl: { rejectUnauthorized: false } }; } }") == ["low"]
    assert _cert_sev("function f(skipVerification){ if (skipVerification) return { rejectUnauthorized: false }; }") == ["low"]


def test_reject_unauthorized_unconditional_stays_high():
    assert _cert_sev("const agent = new https.Agent({ rejectUnauthorized: false });") == ["high"]


def test_reject_unauthorized_in_flag_expression_or_client_cert_server_is_low():
    assert _cert_sev("const o = { ...(pool.skipSslCertificateValidation === true && { rejectUnauthorized: false }) };") == ["low"]
    assert _cert_sev("const o = { ...(opts.ignoreSSLIssues ? { rejectUnauthorized: false } : {}) };") == ["low"]
    assert _cert_sev("https.createServer({ requestCert: true, rejectUnauthorized: false }, h);") == ["low"]


def _weak(code: str) -> list[str]:
    from pathlib import Path
    from vetgate import languages
    p = Path("t.ts")
    fs, _ = languages.for_path(p).analyze(p, code.encode(), ["security"], {})
    return [f["rule"] for f in fs if f["rule"] == "WEAK_CRYPTO"]


def test_md5_for_digest_auth_and_avatar_key_is_quiet():
    assert not _weak("function d(auth, realm){ const ha1 = crypto.createHash('md5').update(`${auth.password}:${realm}`).digest('hex'); return ha1; }")
    assert not _weak("function me(user){ return { emailMd5: crypto.createHash('md5').update(user.email).digest('hex'), emailVerified: user.emailVerified }; }")


def test_md5_of_credentials_still_fires():
    assert _weak("export function getAutomaticSecret(c){ const data = `${c.clientId},${c.clientSecret}`; return createHash('md5').update(data).digest('hex'); }")


def _xss(code: str) -> list[str]:
    from pathlib import Path
    from vetgate import languages
    p = Path("t.ts")
    fs, _ = languages.for_path(p).analyze(p, code.encode(), ["security"], {})
    return [f["rule"] for f in fs if f["rule"] == "XSS_RAW_HTML"]


def test_reflecting_request_data_as_text_plain_is_quiet():
    assert not _xss("function w(req,res){ res.status(200).type('text/plain').send(req.query.check); }")
    assert not _xss("function w(req,res){ res.setHeader('Content-Type', 'text/plain'); res.send(req.query.check); }")


def test_reflecting_request_data_as_html_still_fires():
    assert _xss("function w(req,res){ res.send(req.query.name); }")


def _cfg(name: str, text: str) -> list[str]:
    from pathlib import Path
    from vetgate.languages.config import scan_text
    return [k for _, _, k, _ in scan_text(Path(name), text)]


def test_script_name_and_commented_example_are_not_secrets():
    assert not _cfg("appsettings.Development.json", '{\n  "SecretsSetup": "setup_secrets.ps1"\n}\n')
    assert not _cfg("appsettings.json", '{\n  //      "AdminPassword": "OrchardCoreRules1!",\n}\n')


def test_real_json_secret_still_found():
    assert _cfg("appsettings.json", '{\n  "AdminPassword": "Xk39sLq02Zp!",\n}\n')
