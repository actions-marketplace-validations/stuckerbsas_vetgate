using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Web;

public static class ReturnTarget
{
    public static string Local(this HttpRequest request, IUrlHelper url)
    {
        var requested = request.Query["next"].ToString();
        return url.IsLocalUrl(requested) ? requested : "/";
    }
}
