"""Web rules (vetgate/web.py): MASS_ASSIGNMENT_ROLE, UNSAFE_FILE_UPLOAD, WEBSHELL_PATTERN and the B2b heuristics."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import languages  # noqa: E402
from vetgate.web import yield_to  # noqa: E402


def rules(lang: str, name: str, code: str) -> list[tuple[str, int, str]]:
    pack = languages.get(lang)
    fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
    return [(f["rule"], f["line"], f["severity"]) for f in fs
            if f["rule"] in {"MASS_ASSIGNMENT_ROLE", "UNSAFE_FILE_UPLOAD", "WEBSHELL_PATTERN"}]


class WebRuleTests(unittest.TestCase):
    def test_role_from_request_in_admin_route_is_not_reported(self):
        code = ('app.post("/admin/register", requireAdmin, async (req, res) => {\n'
                '  await User.create({ email: req.body.email, role: req.body.role });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [])

    def test_caller_role_check_in_handler_silences(self):
        code = ('app.post("/register", async (req, res) => {\n'
                '  if (req.user.role !== "owner") return res.sendStatus(403);\n'
                '  await User.create({ email: req.body.email, role: req.body.role });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [])

    def test_profile_update_role_is_medium(self):
        code = ('app.put("/profile", async (req, res) => {\n'
                '  await User.update({ role: req.body.role }, { where: { id: req.user.id } });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [("MASS_ASSIGNMENT_ROLE", 2, "medium")])

    def test_role_after_query_filter_still_counts_as_write(self):
        code = ('app.put("/profile", async (req, res) => {\n'
                '  await User.findByIdAndUpdate(req.user.id, { role: req.body.role });\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [("MASS_ASSIGNMENT_ROLE", 2, "medium")])
        php = ("<?php\nclass ProfileController extends Controller {\n"
               "  public function update(Request $request, $id) {\n"
               "    User::where('id', $id)->update(['role' => $request->input('role')]);\n  }\n}\n")
        self.assertEqual(rules("php", "ProfileController.php", php), [("MASS_ASSIGNMENT_ROLE", 4, "medium")])

    def test_role_in_query_filter_is_a_read(self):
        code = ('app.get("/profile/peers", async (req, res) => {\n'
                '  res.json(await User.find({ where: { role: req.query.role } }));\n});\n')
        self.assertEqual(rules("nodejs", "routes.ts", code), [])

    def test_extension_suffix_is_not_an_allow_list(self):
        code = ('const storage = multer.diskStorage({\n'
                '  destination: "public/uploads",\n'
                '  filename: (req, file, cb) => cb(null, file.originalname + ".bak"),\n});\n')
        self.assertEqual(rules("nodejs", "upload.ts", code), [("UNSAFE_FILE_UPLOAD", 3, "high")])

    def test_eloquent_create_all_is_low(self):
        code = ("<?php\nclass AuthController extends Controller {\n"
                "  public function register(Request $request) {\n"
                "    return User::create($request->all());\n  }\n}\n")
        self.assertEqual(rules("php", "AuthController.php", code), [("MASS_ASSIGNMENT_ROLE", 4, "low")])

    def test_upload_outside_served_folder_is_low_and_escalated(self):
        code = ('const storage = multer.diskStorage({\n'
                '  destination: "/srv/data",\n'
                '  filename: (req, file, cb) => cb(null, file.originalname),\n});\n')
        pack = languages.get("nodejs")
        fs, _ = pack.analyze(Path("upload.ts"), code.encode(), ["security"], {})
        up = [f for f in fs if f["rule"] == "UNSAFE_FILE_UPLOAD"]
        self.assertEqual([(f["line"], f["severity"], f.get("escalate")) for f in up], [(3, "low", True)])

    def test_multer_file_filter_silences(self):
        code = ('const up = multer({ storage: multer.diskStorage({\n'
                '  destination: "public/uploads",\n'
                '  filename: (req, file, cb) => cb(null, file.originalname),\n}), fileFilter });\n')
        self.assertEqual(rules("nodejs", "upload.ts", code), [])

    def test_webshell_request_value_called(self):
        code = "<?php\n$_GET['f']($_GET['a']);\n"
        self.assertIn(("WEBSHELL_PATTERN", 2, "high"), rules("php", "x.php", code))

    def test_yield_keeps_higher_severity_web_finding(self):
        web = {"rule": "WEBSHELL_PATTERN", "line": 3, "severity": "high", "_yield": ({"CODE_INJECTION"}, 3, 3)}
        low = {"rule": "CODE_INJECTION", "line": 3, "severity": "low"}
        self.assertEqual([f["rule"] for f in yield_to([dict(web), low])], ["WEBSHELL_PATTERN", "CODE_INJECTION"])
        high = {"rule": "CODE_INJECTION", "line": 3, "severity": "high"}
        self.assertEqual([f["rule"] for f in yield_to([dict(web), high])], ["CODE_INJECTION"])
        self.assertNotIn("_yield", yield_to([dict(web)])[0])


B2B = {"IDOR_UNSCOPED_LOOKUP", "ADMIN_ROUTE_NO_ROLE", "AUTH_NO_RATE_LIMIT", "UNBOUNDED_EXPORT"}


def b2b(lang: str, name: str, code: str) -> list[tuple[str, int, str]]:
    pack = languages.get(lang)
    fs, _ = pack.analyze(Path(name), code.encode(), ["security"], {})
    return [(f["rule"], f["line"], f["severity"]) for f in fs if f["rule"] in B2B]


class WebHeuristicTests(unittest.TestCase):
    def test_login_form_page_is_not_the_login_endpoint(self):
        code = ("<?php\nclass ResetController {\n"
                "  public function showResetForm($token) { return view('reset', ['password' => '']); }\n}\n")
        self.assertEqual(b2b("php", "ResetController.php", code), [])

    def test_login_with_lockout_off_is_flagged_low(self):
        code = ("public class LoginController : ControllerBase {\n"
                "  [HttpPost(\"login\")]\n  public async Task<IActionResult> Login(LoginDto d) {\n"
                "    var r = await _s.PasswordSignInAsync(d.Email, d.Password, false, lockoutOnFailure: false);\n"
                "    return Ok();\n  }\n}\n")
        self.assertEqual(b2b("csharp", "LoginController.cs", code), [("AUTH_NO_RATE_LIMIT", 4, "low")])

    def test_rate_limit_in_file_silences_login(self):
        code = ("const rateLimit = require('express-rate-limit');\nconst lim = rateLimit({ max: 5 });\n"
                "app.post('/login', lim, (req, res) => { check(req.body.password); });\n")
        self.assertEqual(b2b("nodejs", "auth.js", code), [])

    def test_one_login_finding_per_file(self):
        code = ("<?php\nclass LoginController {\n"
                "  public function login($request) { return check($request->password); }\n"
                "  public function loginJson($request) { return check($request->password); }\n}\n")
        got = [r for r in b2b("php", "LoginController.php", code) if r[0] == "AUTH_NO_RATE_LIMIT"]
        self.assertEqual(len(got), 1)

    def test_owner_scoped_lookup_is_quiet(self):
        code = ("router.get('/orders/:id', requireAuth, async (req, res) => {\n"
                "  res.json(await Order.findOne({ _id: req.params.id, owner: req.user.id }));\n});\n")
        self.assertEqual(b2b("nodejs", "orders.ts", code), [])


if __name__ == "__main__":
    unittest.main()
