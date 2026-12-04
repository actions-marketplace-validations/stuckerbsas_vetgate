using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace Catalog.Controllers;

public class UserXmlController : Controller
{
    [HttpPost]
    public IActionResult Login(string user, string pass)
    {
        var doc = new XmlDocument();
        doc.Load("users.xml");
        var node = doc.SelectSingleNode("/users/user[name='" + user + "' and pass='" + pass + "']");
        return node == null ? Unauthorized() : Ok();
    }
}
