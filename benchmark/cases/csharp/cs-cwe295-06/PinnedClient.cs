using System.Net.Http;

namespace Net;

public class PinnedClient
{
    private const string Pin = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678";

    public HttpClient Create()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, cert, chain, err) =>
            cert is not null && string.Equals(cert.Thumbprint, Pin, StringComparison.OrdinalIgnoreCase);
        return new HttpClient(h);
    }
}
