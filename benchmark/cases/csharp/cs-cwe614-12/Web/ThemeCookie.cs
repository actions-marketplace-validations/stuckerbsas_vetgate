public class ThemeCookie {
    public void Set(HttpResponse res, string theme) {
        res.Cookies.Append("theme", theme, new CookieOptions { HttpOnly = false, Secure = true, SameSite = SameSiteMode.Lax });
    }
}
