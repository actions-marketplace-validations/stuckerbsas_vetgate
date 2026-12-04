using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace Auth;

public static class LooseParams
{
    public static TokenValidationParameters Create() => new TokenValidationParameters
    {
        ValidIssuer = "https://sts.example.com",
        SignatureValidator = (token, parameters) => new JsonWebToken(token),
        ValidateAudience = true
    };
}
