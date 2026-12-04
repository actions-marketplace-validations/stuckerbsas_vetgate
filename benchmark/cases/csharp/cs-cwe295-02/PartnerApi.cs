using System.Net.Http;

namespace Net;

public class PartnerApi
{
    private readonly HttpClient _client = new HttpClient(new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
    });

    public Task<string> Status() => _client.GetStringAsync("https://partner.example.com/status");
}
