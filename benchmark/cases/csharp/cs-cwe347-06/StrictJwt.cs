using Microsoft.IdentityModel.Tokens;

namespace Auth;

public class StrictJwt
{
    public TokenValidationParameters Params(SecurityKey key) => new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuer = "orders",
        ValidateAudience = true,
        ValidAudience = "orders-api",
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromSeconds(30),
        IssuerSigningKey = key,
        ValidateIssuerSigningKey = true
    };
}
