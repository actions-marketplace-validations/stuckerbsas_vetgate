// FIXTURE-RULES: CERT_VALIDATION_DISABLED
using System;
using System.Net.Http;

namespace VetGate.Fixtures.FlagDefaultsCert;

public sealed class GatewayOptions
{
    public bool VerifyServerCertificate { get; set; }
}

public sealed class PinnedOptions
{
    public bool VerifyServerCertificate { get; set; } = true;
}

public static class Handlers
{
    public static HttpClientHandler Bad(GatewayOptions options)
    {
        var handler = new HttpClientHandler();
        if (!options.VerifyServerCertificate)
        {
            handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true; // EXPECT: CERT_VALIDATION_DISABLED
        }
        return handler;
    }

    // The switch is on by default: the opt-out is a deliberate per-target choice. Still reported, but only as low.
    public static HttpClientHandler Good(PinnedOptions options)
    {
        var handler = new HttpClientHandler();
        if (!options.VerifyServerCertificate)
        {
            handler.ServerCertificateCustomValidationCallback = (_, _, _, _) => true; // EXPECT: CERT_VALIDATION_DISABLED
        }
        return handler;
    }
}
