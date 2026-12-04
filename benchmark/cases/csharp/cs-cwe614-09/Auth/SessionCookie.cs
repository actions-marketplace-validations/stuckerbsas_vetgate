public class SessionCookie {
    public void Issue(HttpResponse res, string id) {
        var opts = new CookieOptions();
        opts.Secure = true;
        opts.HttpOnly = false;
        res.Cookies.Append("SessionId", id, opts);
    }
}
