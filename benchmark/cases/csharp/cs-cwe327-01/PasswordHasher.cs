using System.Security.Cryptography;
using System.Text;

namespace Auth;

public class PasswordHasher
{
    public string HashPassword(string password)
    {
        using var md5 = MD5.Create();
        var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        return Convert.ToHexString(bytes);
    }

    public bool Verify(string password, string stored) => HashPassword(password) == stored;
}
