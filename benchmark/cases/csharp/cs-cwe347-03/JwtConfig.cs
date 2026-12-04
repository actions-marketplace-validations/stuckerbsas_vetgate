using Microsoft.IdentityModel.Tokens;

namespace Auth;

public class JwtConfig
{
    public TokenValidationParameters Params()
    {
        var p = new TokenValidationParameters();
        p.ValidIssuer = "orders";
        p.RequireSignedTokens = false;
        return p;
    }
}
