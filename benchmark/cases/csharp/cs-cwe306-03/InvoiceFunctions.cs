using Microsoft.Azure.Functions.Worker;
using Microsoft.Azure.Functions.Worker.Http;

namespace Fn;

public class InvoiceFunctions
{
    [Function("ExportInvoices")]
    public async Task<HttpResponseData> Run([HttpTrigger(AuthorizationLevel.Anonymous, "get")] HttpRequestData req)
    {
        var res = req.CreateResponse(System.Net.HttpStatusCode.OK);
        await res.WriteStringAsync("[]");
        return res;
    }
}
