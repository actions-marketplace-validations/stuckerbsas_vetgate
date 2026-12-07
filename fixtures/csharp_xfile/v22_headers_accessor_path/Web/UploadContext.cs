using Microsoft.AspNetCore.Http;

namespace Shop.Web;

public class UploadContext
{
    private readonly IHttpContextAccessor _accessor;

    public UploadContext(IHttpContextAccessor accessor)
    {
        _accessor = accessor;
    }

    public string RequestedName()
    {
        return _accessor.HttpContext!.Request.Headers["X-File-Name"].ToString();
    }
}
