// FIXTURE-RULES: INSECURE_COOKIE
using System;
using Microsoft.AspNetCore.Http;

namespace VetGate.Fixtures;

public sealed class CookieAttributes
{
    public void SignIn(HttpResponse response, string token)
    {
        var options = new CookieOptions
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None, // EXPECT: INSECURE_COOKIE
        };
        response.Cookies.Append("auth_token", token, options);
    }

    public void SignInLax(HttpResponse response, string token)
    {
        var options = new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax };
        response.Cookies.Append("auth_token", token, options);
    }

    public void WidgetCookie(HttpResponse response)
    {
        // SAFE: not an auth/session cookie (embedded widget preference)
        var options = new CookieOptions { Secure = true, SameSite = SameSiteMode.None };
        response.Cookies.Append("widget_theme", "dark", options);
    }

    public void SharedDomain(HttpResponse response, string token)
    {
        var options = new CookieOptions();
        options.Domain = ".example.com"; // EXPECT: INSECURE_COOKIE
        response.Cookies.Append("session_id", token, options);
    }

    public void ExactDomain(HttpResponse response, string token)
    {
        var options = new CookieOptions();
        options.Domain = "app.example.com";
        response.Cookies.Append("session_id", token, options);
    }

    public void LongSession(HttpResponse response, string token)
    {
        var options = new CookieOptions { Secure = true, HttpOnly = true };
        options.Expires = DateTime.UtcNow.AddYears(1); // EXPECT: INSECURE_COOKIE
        response.Cookies.Append("session_token", token, options);
    }

    public void ShortSession(HttpResponse response, string token)
    {
        var options = new CookieOptions { Secure = true, HttpOnly = true };
        options.Expires = DateTime.UtcNow.AddHours(8);
        response.Cookies.Append("session_token", token, options);
    }

    public void RememberMe(HttpResponse response, string token)
    {
        // SAFE: explicit remember-me token
        var options = new CookieOptions { Secure = true, HttpOnly = true };
        options.Expires = DateTime.UtcNow.AddYears(1);
        response.Cookies.Append("remember_me_token", token, options);
    }

    public void Culture(HttpResponse response)
    {
        var options = new CookieOptions();
        options.Expires = DateTime.UtcNow.AddYears(1);
        response.Cookies.Append("culture", "es", options);
    }
}
