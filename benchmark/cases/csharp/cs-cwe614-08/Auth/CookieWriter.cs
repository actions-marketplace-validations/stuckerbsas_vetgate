public class CookieWriter {
    public void Write(HttpResponse res, string token) {
        res.Cookies.Append("AuthToken", token, new CookieOptions {
            Secure = false,
            HttpOnly = true
        });
    }
}
