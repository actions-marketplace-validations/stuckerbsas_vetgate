// FIXTURE-RULES: XXE, CERT_VALIDATION_DISABLED, PATH_TRAVERSAL, OPEN_REDIRECT
using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Http;
using System.Net.Security;
using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.ValidationProof2;

public class Proofs : Controller
{
    // Lifecycle: the secure write must come before the first use and run on every path.
    public static XmlReader LateFix(System.IO.Stream x)
    {
        var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; // EXPECT: XXE
        var r = XmlReader.Create(x, s);
        s.DtdProcessing = DtdProcessing.Prohibit;
        return r;
    }
    public static XmlReader EarlyFix(System.IO.Stream x)
    {
        var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        s.DtdProcessing = DtdProcessing.Prohibit;
        return XmlReader.Create(x, s);
    }
    public static XmlReader FixInIf(System.IO.Stream x, bool strict)
    {
        var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; // EXPECT: XXE
        if (strict) { s.DtdProcessing = DtdProcessing.Prohibit; }
        return XmlReader.Create(x, s);
    }

    // Certificate callbacks: secure only when it really compares.
    public static HttpClientHandler CertNone()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return h;
    }
    public static HttpClientHandler CertNullCheck()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => c != null; // EXPECT: CERT_VALIDATION_DISABLED
        return h;
    }
    public static HttpClientHandler CertAny()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => { return true; }; // EXPECT: CERT_VALIDATION_DISABLED
        return h;
    }

    // Allow-lists count only when nothing can add to them.
    private static readonly string[] Roots = { "/srv/a", "/srv/b" };
    private static readonly List<string> Open = new() { "/srv/a" };
    [HttpGet("l1")] public string L1([FromQuery] string n) { if (!Roots.Contains(n)) return ""; return System.IO.File.ReadAllText(n); }
    [HttpGet("l2")] public string L2([FromQuery] string n) { Open.Add(n); if (!Open.Contains(n)) return ""; return System.IO.File.ReadAllText(n); } // EXPECT: PATH_TRAVERSAL

    // A canonical path checked against a fixed prefix.
    [HttpGet("p1")] public string P1([FromQuery] string n) { var full = Path.GetFullPath(Path.Combine("/srv/data", n)); if (!full.StartsWith("/srv/data/", StringComparison.Ordinal)) return ""; return System.IO.File.ReadAllText(full); }
    [HttpGet("p2")] public string P2([FromQuery] string n) { var full = Path.Combine("/srv/data", n); if (!full.StartsWith("/srv/data/")) return ""; return System.IO.File.ReadAllText(full); } // EXPECT: PATH_TRAVERSAL

    // A proof taken early is cancelled by a later write before the check is used.
    [HttpGet("r1")] public IActionResult R1([FromQuery] string u) { var ok = Url.IsLocalUrl(u); if (!ok) return Redirect("/"); return Redirect(u); }
    [HttpGet("r2")] public IActionResult R2([FromQuery] string u, string other) { var ok = Url.IsLocalUrl(u); u = other; if (!ok) return Redirect("/"); return Redirect(u); } // EXPECT: OPEN_REDIRECT
}
