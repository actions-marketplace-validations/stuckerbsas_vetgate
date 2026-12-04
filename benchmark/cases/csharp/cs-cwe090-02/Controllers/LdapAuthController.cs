using System.DirectoryServices.Protocols;
using Microsoft.AspNetCore.Mvc;

namespace Directory.Controllers;

public class LdapAuthController : Controller
{
    private readonly LdapConnection _conn;
    public LdapAuthController(LdapConnection c) { _conn = c; }

    [HttpPost]
    public IActionResult Lookup()
    {
        var name = Request.Form["name"].ToString();
        var req = new SearchRequest("dc=corp,dc=local", "(cn=" + name + ")", SearchScope.Subtree, "mail");
        var resp = (SearchResponse)_conn.SendRequest(req);
        return Json(resp.Entries.Count);
    }
}
