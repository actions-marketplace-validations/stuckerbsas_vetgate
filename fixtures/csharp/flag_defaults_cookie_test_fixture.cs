// FIXTURE-RULES: INSECURE_COOKIE
using System;
using Microsoft.AspNetCore.Http;

namespace VetGate.Fixtures.FlagDefaultsCookie;

public sealed class OffByDefault
{
    public bool UseSecure { get; set; }
}

public sealed class OnByDefault
{
    public bool UseSecure { get; set; } = true;
}

public sealed class OffButEnabled
{
    public bool UseSecure { get; set; }
    public void Enable() { UseSecure = true; }
}

public sealed class Writers
{
    private readonly OffByDefault _off = new();

    public void Bad(HttpResponse r)
    {
        var o = new CookieOptions { HttpOnly = true };
        o.Secure = _off.UseSecure; // EXPECT: INSECURE_COOKIE
        r.Cookies.Append("sid", "x", o);
    }

    // The class turns the switch on somewhere: not insecure by default.
    public void Enabled(HttpResponse r, OffButEnabled cfg)
    {
        var o = new CookieOptions { HttpOnly = true };
        o.Secure = cfg.UseSecure;
        r.Cookies.Append("sid", "x", o);
    }

    public void Good(HttpResponse r, OnByDefault cfg)
    {
        var o = new CookieOptions { HttpOnly = true };
        o.Secure = cfg.UseSecure;
        r.Cookies.Append("sid", "x", o);
    }

    public void Unknown(HttpResponse r, bool fromCaller)
    {
        var o = new CookieOptions { HttpOnly = true };
        o.Secure = fromCaller;
        r.Cookies.Append("sid", "x", o);
    }

    // A local carries the flag: the last assignment before the use decides.
    public void LocalOff(HttpResponse r)
    {
        var secure = false;
        var o = new CookieOptions { HttpOnly = true };
        o.Secure = secure; // EXPECT: INSECURE_COOKIE
        r.Cookies.Append("sid", "x", o);
    }

    public void LocalOverwritten(HttpResponse r)
    {
        var secure = false;
        secure = true;
        var o = new CookieOptions { HttpOnly = true };
        o.Secure = secure;
        r.Cookies.Append("sid", "x", o);
    }
}
