using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Net;

public class LegacyClient
{
    private static bool AcceptAll(object sender, X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors)
    {
        return true;
    }

    public HttpClient Build()
    {
        var h = new SocketsHttpHandler();
        h.SslOptions.RemoteCertificateValidationCallback = AcceptAll;
        return new HttpClient(h);
    }
}
