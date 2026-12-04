using Microsoft.AspNetCore.Http;

namespace Auth;

public class TokenCookieWriter
{
    public void Write(HttpResponse response, string jwt)
    {
        var options = new CookieOptions();
        options.HttpOnly = true;
        options.Secure = false;
        options.SameSite = SameSiteMode.Lax;
        response.Cookies.Append("access_token", jwt, options);
    }
}
