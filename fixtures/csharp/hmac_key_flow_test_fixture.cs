// FIXTURE-RULES: HARDCODED_SECRET
using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.IdentityModel.Tokens;

namespace VetGate.Fixtures.HmacKeyFlow;

public sealed class FallbackSigner
{
    private const string FallbackKey = "change-me-locally-please";
    private readonly string _key;

    public FallbackSigner(IConfiguration configuration)
    {
        _key = configuration["Signing:Key"] is { Length: > 0 } configured ? configured : FallbackKey;
    }

    public byte[] Sign(byte[] data)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(_key)); // EXPECT: HARDCODED_SECRET
        return hmac.ComputeHash(data);
    }

    public SymmetricSecurityKey Jwt()
    {
        return new SymmetricSecurityKey(Encoding.UTF8.GetBytes(FallbackKey)); // EXPECT: HARDCODED_SECRET
    }
}

public sealed class ConfiguredSigner
{
    private const string KeyName = "Signing:Key";
    private readonly string _key;

    // The only constant is the name of the setting; a missing value fails instead of falling back.
    public ConfiguredSigner(IConfiguration configuration)
    {
        _key = configuration[KeyName] ?? throw new InvalidOperationException("Signing key missing");
    }

    public byte[] Sign(byte[] data)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(_key));
        return hmac.ComputeHash(data);
    }
}

public sealed class DerivedSigner
{
    private const string Seed = "tenant-seed-value";

    // A constant mixed into a derivation with a secret salt is not the key itself.
    public byte[] Sign(byte[] data, byte[] salt)
    {
        using var kdf = new Rfc2898DeriveBytes(Seed, salt, 100_000, HashAlgorithmName.SHA256);
        using var hmac = new HMACSHA256(kdf.GetBytes(32));
        return hmac.ComputeHash(data);
    }
}
