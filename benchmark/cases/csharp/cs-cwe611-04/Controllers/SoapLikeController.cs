using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace Api.Controllers;

[ApiController]
public class SoapLikeController : ControllerBase
{
    [HttpPost("/xml")]
    public IActionResult Receive()
    {
        var s = new XmlReaderSettings();
        s.MaxCharactersFromEntities = 0;
        s.DtdProcessing = DtdProcessing.Parse;
        using var xr = XmlReader.Create(Request.Body, s);
        var doc = new XmlDocument();
        doc.Load(xr);
        return Ok(doc.OuterXml.Length);
    }
}
