// FIXTURE-RULES: LDAP_INJ, OPEN_REDIRECT
using System.DirectoryServices;
using System.Linq;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.HelperBodyProof;

// A helper's body decides, not its name: escaping that really covers the filter metacharacters is proof,
// a helper that is called "Escape" but returns its input is not.
public class DirectoryController : Controller
{
    private static string EscapeFilter(string s) =>
        s.Replace("\\", "\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29");

    private static string EscapeNothing(string s) => s;

    private static string EscapeOnlyStar(string s) => s.Replace("*", "");

    private static string Sanitize(string v) => string.Concat(v.Select(c => "*()\\".Contains(c) ? $"\{(int)c:x2}" : c.ToString()));

    [HttpGet("l1")] public object L1([FromQuery] string uid, DirectorySearcher q) { q.Filter = $"(uid={EscapeFilter(uid)})"; return q.FindOne(); }
    [HttpGet("l2")] public object L2([FromQuery] string uid, DirectorySearcher q) { q.Filter = $"(uid={EscapeNothing(uid)})"; return q.FindOne(); } // EXPECT: LDAP_INJ
    [HttpGet("l3")] public object L3([FromQuery] string uid, DirectorySearcher q) { q.Filter = $"(uid={Sanitize(uid)})"; return q.FindOne(); }
    [HttpGet("l4")] public object L4([FromQuery] string uid, DirectorySearcher q) { q.Filter = $"(uid={EscapeOnlyStar(uid)})"; return q.FindOne(); } // EXPECT: LDAP_INJ

    // hand-written local-URL checks
    public bool IsLocal(string url) =>
        url.Length > 0 && ((url[0] == '/' && (url.Length == 1 || (url[1] != '/' && url[1] != '\\'))) || (url.Length > 1 && url[0] == '~' && url[1] == '/'));

    public bool LooksLocal(string url) => url.Length > 0 && url[0] == '/';

    [HttpGet("r1")] public IActionResult R1([FromQuery] string u) { if (IsLocal(u)) { return Redirect(u); } return Ok(); }
    [HttpGet("r2")] public IActionResult R2([FromQuery] string u) { if (LooksLocal(u)) { return Redirect(u); } return Ok(); } // EXPECT: OPEN_REDIRECT
}
