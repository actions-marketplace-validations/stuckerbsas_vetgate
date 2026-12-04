namespace Shop.Api.Security;

public class TokenValidator : ITokenValidator
{
    public bool ValidateToken(string token) => true;
}
