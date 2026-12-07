// FIXTURE-RULES: XXE, CERT_VALIDATION_DISABLED
using System;
using System.Net.Http;
using System.Xml;

namespace VetGate.Fixtures.Lifecycle;

public static class Xml
{
    // Built permissive, hardened by the callee that receives it, on every path.
    private static XmlReaderSettings Open() => new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = new XmlUrlResolver() };
    private static XmlReaderSettings Close(XmlReaderSettings s) { s.DtdProcessing = DtdProcessing.Prohibit; s.XmlResolver = null; return s; }
    public static XmlReader Safe(System.IO.Stream x) => XmlReader.Create(x, Close(Open()));

    // Hardened later in the same method.
    public static XmlReader SafeSameMethod(System.IO.Stream x)
    {
        var s = new XmlReaderSettings();
        s.DtdProcessing = DtdProcessing.Parse;
        s.DtdProcessing = DtdProcessing.Prohibit;
        return XmlReader.Create(x, s);
    }

    // A factory whose result is hardened at one call site but used raw at another.
    private static XmlReaderSettings Make() => new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; // EXPECT: XXE
    public static XmlReader Mixed1(System.IO.Stream x) => XmlReader.Create(x, Close(Make()));
    public static XmlReader Mixed2(System.IO.Stream x) => XmlReader.Create(x, Make());

    // Hardening only on one branch does not count.
    public static XmlReader Branch(System.IO.Stream x, bool strict)
    {
        var s = new XmlReaderSettings();
        s.DtdProcessing = DtdProcessing.Parse; // EXPECT: XXE
        if (strict) s.DtdProcessing = DtdProcessing.Prohibit;
        return XmlReader.Create(x, s);
    }

    // The secure value comes first and the weak one wins.
    public static XmlReader Reverse(System.IO.Stream x)
    {
        var s = new XmlReaderSettings();
        s.DtdProcessing = DtdProcessing.Prohibit;
        s.DtdProcessing = DtdProcessing.Parse; // EXPECT: XXE
        return XmlReader.Create(x, s);
    }

    // A different object is hardened, not this one.
    public static XmlReader Other(System.IO.Stream x)
    {
        var weak = new XmlReaderSettings();
        weak.DtdProcessing = DtdProcessing.Parse; // EXPECT: XXE
        var strict = new XmlReaderSettings();
        strict.DtdProcessing = DtdProcessing.Prohibit;
        return XmlReader.Create(x, weak);
    }
}

public static class Tls
{
    private static HttpClientHandler Permissive()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
        return h;
    }

    private static HttpClientHandler Tighten(HttpClientHandler h)
    {
        h.ServerCertificateCustomValidationCallback = null;
        return h;
    }

    public static HttpClient Safe() => new HttpClient(Tighten(Permissive()));

    public static HttpClient Reset()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == System.Net.Security.SslPolicyErrors.None;
        return new HttpClient(h);
    }

    // Never hardened.
    public static HttpClient Open()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (_, _, _, _) => true; // EXPECT: CERT_VALIDATION_DISABLED
        return new HttpClient(h);
    }
}
