using Microsoft.Extensions.Logging;

namespace Auth;

public class LoginService
{
    private readonly ILogger<LoginService> _logger;
    private readonly IUserStore _users;
    public LoginService(ILogger<LoginService> logger, IUserStore users) { _logger = logger; _users = users; }

    public async Task<bool> Login(string email, string password)
    {
        _logger.LogInformation("Login attempt for {Email} with password {Password}", email, password);
        return await _users.Verify(email, password);
    }
}
