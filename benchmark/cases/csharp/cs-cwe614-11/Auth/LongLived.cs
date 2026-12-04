public class Issuer {
    public void Issue(HttpResponse res, string jwt) {
        res.Cookies.Append("session_token", jwt, new CookieOptions {
            Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax,
            Expires = DateTimeOffset.UtcNow.AddDays(365)
        });
    }
}
