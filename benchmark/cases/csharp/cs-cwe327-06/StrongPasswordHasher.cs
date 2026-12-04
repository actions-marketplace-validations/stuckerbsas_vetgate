using System.Security.Cryptography;

namespace Auth;

public class StrongPasswordHasher
{
    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, 210_000, HashAlgorithmName.SHA256, 32);
        return Convert.ToBase64String(salt) + "." + Convert.ToBase64String(key);
    }

    public byte[] Seal(byte[] key, byte[] nonce, byte[] data, byte[] tag, byte[] outBuf)
    {
        using var gcm = new AesGcm(key, 16);
        gcm.Encrypt(nonce, data, outBuf, tag);
        return outBuf;
    }
}
