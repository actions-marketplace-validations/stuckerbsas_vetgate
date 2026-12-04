using Microsoft.Extensions.Logging;

namespace Auth;

public class TokenInfoLogger
{
    private readonly ILogger<TokenInfoLogger> _logger;
    public TokenInfoLogger(ILogger<TokenInfoLogger> logger) => _logger = logger;

    public void Issued(string tokenType, DateTime tokenExpiry, string userId)
    {
        _logger.LogInformation("Issued {TokenType} to {User}, expires {TokenExpiry}", tokenType, userId, tokenExpiry);
    }
}
