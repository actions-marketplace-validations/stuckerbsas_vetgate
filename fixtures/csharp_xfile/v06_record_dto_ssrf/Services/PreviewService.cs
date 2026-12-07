using Shop.Models;

namespace Shop.Services;

public interface IPreviewService
{
    Task<string> LoadAsync(FetchRequest request);
}

public class PreviewService : IPreviewService
{
    private readonly HttpClient _http;

    public PreviewService(HttpClient http)
    {
        _http = http;
    }

    public async Task<string> LoadAsync(FetchRequest request)
    {
        _http.Timeout = TimeSpan.FromSeconds(request.TimeoutSeconds);
        return await _http.GetStringAsync(request.Url); // EXPECT: SSRF
    }
}
