// FIXTURE-RULES: WEAK_CRYPTO
using System;
using System.Security.Cryptography;
using System.Text;

namespace VetGate.Fixtures;

public sealed class CryptoVariants
{
    // 1. VULNERABLE: MD5 for password hashing
    public string HashPassword(string password)
    {
        var bytes = MD5.HashData(Encoding.UTF8.GetBytes(password)); // EXPECT: WEAK_CRYPTO
        return Convert.ToHexString(bytes);
    }

    // 2. VULNERABLE: SHA1 for token signatures
    public byte[] SignToken(byte[] payload)
    {
        using var sha = SHA1.Create(); // EXPECT: WEAK_CRYPTO
        return sha.ComputeHash(payload);
    }

    // 3. VULNERABLE: DES cipher (always weak)
    public ICryptoTransform BuildCipher(byte[] key)
    {
        var des = DES.Create(); // EXPECT: WEAK_CRYPTO
        des.Key = key;
        return des.CreateEncryptor();
    }

    // 4. SAFE: MD5 for a content ETag / cache key (non-cryptographic use)
    public string ComputeEtag(byte[] content) => Convert.ToHexString(MD5.HashData(content));

    // 5. SAFE: SHA256 for API key hashing
    public string HashApiKey(string apiKey) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(apiKey)));

    // 6. SAFE: SHA1 certificate thumbprint comparison
    public bool MatchThumbprint(byte[] rawCert, string expected) =>
        Convert.ToHexString(SHA1.HashData(rawCert)) == expected;
}
