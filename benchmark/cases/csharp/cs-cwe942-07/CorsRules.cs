namespace Api;

public class CorsRules
{
    private static readonly string[] Trusted = { "https://a.example.com", "https://b.example.com" };

    public static void Configure(Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder p)
    {
        p.SetIsOriginAllowed(origin => Trusted.Contains(origin))
         .AllowCredentials()
         .AllowAnyHeader();
    }
}
