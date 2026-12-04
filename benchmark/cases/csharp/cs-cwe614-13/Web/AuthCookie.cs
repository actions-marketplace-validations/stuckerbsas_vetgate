public class AuthCookie {
    public void Set(HttpResponse res, string token) {
        res.Cookies.Append("AuthToken", token, new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict });
    }
}
