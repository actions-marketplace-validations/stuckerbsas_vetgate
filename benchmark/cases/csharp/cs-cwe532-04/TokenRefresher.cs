using Microsoft.Extensions.Logging;

namespace Auth;

public class TokenRefresher
{
    private readonly ILogger<TokenRefresher> _logger;
    public TokenRefresher(ILogger<TokenRefresher> logger) => _logger = logger;

    public async Task Refresh(HttpClient c, string refreshToken, string clientSecret)
    {
        var res = await c.PostAsync("/token", new StringContent($"grant_type=refresh_token&refresh_token={refreshToken}&client_secret={clientSecret}"));
        if (!res.IsSuccessStatusCode)
            _logger.LogWarning("Refresh failed for secret {Secret}", clientSecret);
    }
}
