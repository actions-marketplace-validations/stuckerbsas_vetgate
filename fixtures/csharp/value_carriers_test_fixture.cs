// FIXTURE-RULES: CERT_VALIDATION_DISABLED, JWT_VALIDATION_DISABLED, XXE
using System;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Xml;
using Microsoft.IdentityModel.Tokens;

namespace VetGate.Fixtures.ValueCarriers;

public static class Carriers
{
    private static bool AcceptAll(object s, X509Certificate2? c, object? ch, SslPolicyErrors e) => true;
    private static bool Pin(object s, X509Certificate2? c, object? ch, SslPolicyErrors e) => e == SslPolicyErrors.None;

    // The callback / flag / mode lives in a local or a named method before it reaches the setting.
    public static void CertMethodGroup(HttpClientHandler h)
    {
        h.ServerCertificateCustomValidationCallback = AcceptAll; // EXPECT: CERT_VALIDATION_DISABLED
    }

    public static void CertBranch(HttpClientHandler h, bool dev)
    {
        var cb = Pin;
        if (dev) cb = AcceptAll;
        h.ServerCertificateCustomValidationCallback = cb; // EXPECT: CERT_VALIDATION_DISABLED
    }

    public static void CertLocalLambda(HttpClientHandler h)
    {
        Func<object, X509Certificate2?, object?, SslPolicyErrors, bool> cb = (a, b, c, d) => true;
        h.ServerCertificateCustomValidationCallback = cb; // EXPECT: CERT_VALIDATION_DISABLED
    }

    // The last assignment before the use is the safe one.
    public static void CertOverwritten(HttpClientHandler h)
    {
        var cb = AcceptAll;
        cb = Pin;
        h.ServerCertificateCustomValidationCallback = cb;
    }

    public static void CertPinned(HttpClientHandler h)
    {
        h.ServerCertificateCustomValidationCallback = Pin;
    }

    public static void JwtLocal(TokenValidationParameters p)
    {
        var check = false;
        p.ValidateLifetime = check; // EXPECT: JWT_VALIDATION_DISABLED
    }

    public static void JwtOverwritten(TokenValidationParameters p)
    {
        var check = false;
        check = true;
        p.ValidateLifetime = check;
    }

    public static void XxeLocal(XmlReaderSettings s)
    {
        var mode = DtdProcessing.Parse;
        s.DtdProcessing = mode; // EXPECT: XXE
    }

    public static void XxeOverwritten(XmlReaderSettings s)
    {
        var mode = DtdProcessing.Parse;
        mode = DtdProcessing.Prohibit;
        s.DtdProcessing = mode;
    }
}
