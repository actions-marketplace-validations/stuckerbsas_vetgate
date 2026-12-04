using Microsoft.Extensions.Logging;

namespace Auth;

public class MaskedLogin
{
    private readonly ILogger<MaskedLogin> _logger;
    public MaskedLogin(ILogger<MaskedLogin> logger) => _logger = logger;

    public void Log(string apiKey, string userId)
    {
        _logger.LogInformation("Using key {Key} for user {UserId}", apiKey[..8], userId);
    }
}
