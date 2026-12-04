using System.Net.Http;

namespace Net;

public class DefaultTlsClient
{
    private readonly HttpClient _c = new HttpClient();

    public async Task<int> Ping(string url)
    {
        using var req = new HttpRequestMessage(HttpMethod.Head, url);
        var r = await _c.SendAsync(req);
        return (int)r.StatusCode;
    }
}
