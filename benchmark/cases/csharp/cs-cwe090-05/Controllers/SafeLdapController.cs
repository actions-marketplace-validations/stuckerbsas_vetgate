using System.DirectoryServices;
using Microsoft.AspNetCore.Mvc;

namespace Directory.Controllers;

public class SafeLdapController : Controller
{
    private static string EscapeLdapFilter(string s) =>
        s.Replace("\\", "\\5c").Replace("*", "\\2a").Replace("(", "\\28").Replace(")", "\\29").Replace("\0", "\\00");

    [HttpGet]
    public IActionResult Find(string uid)
    {
        var searcher = new DirectorySearcher(new DirectoryEntry("LDAP://dc01"));
        searcher.Filter = $"(&(objectClass=person)(uid={EscapeLdapFilter(uid)}))";
        return Ok(searcher.FindOne()?.Path);
    }
}
