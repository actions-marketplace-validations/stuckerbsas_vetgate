using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Auth;

public class HashedLogging
{
    private readonly ILogger<HashedLogging> _logger;
    public HashedLogging(ILogger<HashedLogging> logger) => _logger = logger;

    private static string Mask(string v) => v.Length <= 4 ? "****" : new string('*', v.Length - 4) + v[^4..];

    public void Attempt(string email, string password)
    {
        var fingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(email)))[..12];
        _logger.LogInformation("Login attempt {Fingerprint} pw={Pw}", fingerprint, Mask(password));
    }
}
