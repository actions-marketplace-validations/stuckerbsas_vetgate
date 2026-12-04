using System.Security.Cryptography;

namespace Auth;

public class SecureTokenGenerator
{
    public string NewToken()
    {
        var bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes);
    }

    public string NewOtp() => RandomNumberGenerator.GetInt32(100000, 1000000).ToString();
}
