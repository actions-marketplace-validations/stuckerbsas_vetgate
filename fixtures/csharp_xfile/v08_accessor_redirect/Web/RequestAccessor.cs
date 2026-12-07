using Microsoft.AspNetCore.Http;

namespace Shop.Web;

public class RequestAccessor
{
    private readonly IHttpContextAccessor _http;

    public RequestAccessor(IHttpContextAccessor http)
    {
        _http = http;
    }

    public string ReturnTarget()
    {
        return _http.HttpContext!.Request.Query["returnUrl"].ToString();
    }
}
