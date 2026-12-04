using System.Net.Http;
using System.Net.Security;

namespace Net;

public static class CheckedClientFactory
{
    public static HttpClient Create()
    {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) =>
            errors == SslPolicyErrors.None;
        return new HttpClient(handler);
    }
}
