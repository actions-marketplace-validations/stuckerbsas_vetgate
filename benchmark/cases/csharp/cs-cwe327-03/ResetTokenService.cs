using System.Security.Cryptography;
using System.Text;

namespace Tokens;

public class ResetTokenService
{
    public string MakeToken(string email, DateTime expires)
    {
        var raw = $"{email}|{expires:O}|static-pepper";
        var hash = SHA1.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash);
    }
}
