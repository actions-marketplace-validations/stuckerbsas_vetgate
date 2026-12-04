using Microsoft.IdentityModel.Tokens;

namespace Auth;

public static class MultiTenantRules
{
    public static TokenValidationParameters Build(byte[] key) => new()
    {
        IssuerSigningKey = new SymmetricSecurityKey(key),
        ValidateIssuerSigningKey = true,
        ValidateIssuer = false,
        ValidateAudience = false,
        ValidateLifetime = true,
        RequireExpirationTime = true,
        RequireSignedTokens = true
    };
}
