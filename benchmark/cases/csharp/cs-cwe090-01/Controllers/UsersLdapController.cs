using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

namespace Directory.Controllers;

[ApiController]
public class UsersLdapController : ControllerBase
{
    [HttpGet("/ldap/user")]
    public IActionResult Find(string uid)
    {
        using var entry = new DirectoryEntry("LDAP://dc01.corp.local");
        using var searcher = new DirectorySearcher(entry);
        searcher.Filter = $"(&(objectClass=person)(uid={uid}))";
        var r = searcher.FindOne();
        return Ok(r?.Path);
    }
}
