using System.DirectoryServices.Protocols;
using Microsoft.AspNetCore.Mvc;

namespace Directory.Controllers;

public class SanitizedLdapController : Controller
{
    private readonly LdapConnection _conn;
    public SanitizedLdapController(LdapConnection c) { _conn = c; }

    [HttpGet]
    public IActionResult Lookup(string name)
    {
        var safe = LdapEncoder.Sanitize(name);
        var req = new SearchRequest("dc=corp,dc=local", $"(cn={safe})", SearchScope.Subtree);
        return Json(((SearchResponse)_conn.SendRequest(req)).Entries.Count);
    }
}

public static class LdapEncoder
{
    public static string Sanitize(string v) => string.Concat(v.Select(c => "*()\\\0".Contains(c) ? $"\\{(int)c:x2}" : c.ToString()));
}
