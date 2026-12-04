using Microsoft.IdentityModel.Tokens;

namespace Auth;

public static class TokenRules
{
    public static TokenValidationParameters Build(byte[] key) => new()
    {
        IssuerSigningKey = new SymmetricSecurityKey(key),
        ValidateLifetime = false,
        ValidateAudience = true,
        ValidAudience = "orders-api"
    };
}
