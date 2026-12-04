using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

namespace Web.Controllers;

public class ImagesController : Controller
{
    [HttpGet]
    public IActionResult Show(int id)
    {
        var data = LoadImage(id);
        var etag = Convert.ToHexString(MD5.HashData(data));
        Response.Headers["ETag"] = "\"" + etag + "\"";
        return File(data, "image/png");
    }

    private static byte[] LoadImage(int id) => new byte[] { 1, 2, 3, (byte)id };
}
