using System.Runtime.Serialization;
using Microsoft.AspNetCore.Mvc;

namespace Rpc.Controllers;

public class RpcController : Controller
{
    [HttpPost]
    public IActionResult Invoke([FromQuery] string typeName)
    {
        var t = Type.GetType(typeName)!;
        var serializer = new DataContractSerializer(t);
        var obj = serializer.ReadObject(Request.Body);
        return Json(obj);
    }
}
