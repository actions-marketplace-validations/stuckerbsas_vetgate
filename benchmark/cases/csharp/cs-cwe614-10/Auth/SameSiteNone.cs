public class Issuer {
    public void Issue(HttpResponse res, string jwt) {
        res.Cookies.Append("auth_token", jwt, new CookieOptions {
            Secure = true, HttpOnly = true,
            SameSite = SameSiteMode.None,
        });
    }
}
