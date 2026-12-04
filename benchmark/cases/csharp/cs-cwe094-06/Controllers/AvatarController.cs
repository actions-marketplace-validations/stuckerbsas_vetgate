using Microsoft.AspNetCore.Mvc;

namespace Util.Controllers;

public class AvatarController : Controller
{
    [HttpPost]
    public IActionResult FromDataUri(string dataUri)
    {
        var comma = dataUri.IndexOf(',');
        var bytes = Convert.FromBase64String(dataUri[(comma + 1)..]);
        System.IO.File.WriteAllBytes("avatars/last.png", bytes);
        return Ok(bytes.Length);
    }
}
