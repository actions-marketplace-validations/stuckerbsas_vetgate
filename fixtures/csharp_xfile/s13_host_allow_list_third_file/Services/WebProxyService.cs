namespace Shop.Services;

public interface IWebProxyService
{
    Task<string> FetchAsync(string address);
}

public class WebProxyService : IWebProxyService
{
    private readonly HttpClient _client;

    public WebProxyService(HttpClient client)
    {
        _client = client;
    }

    public async Task<string> FetchAsync(string address)
    {
        return await _client.GetStringAsync(address);
    }
}
