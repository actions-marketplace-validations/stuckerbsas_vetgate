using Microsoft.AspNetCore.Cors.Infrastructure;

namespace Api;

public static class CorsSetup
{
    public static CorsPolicy Build()
    {
        return new CorsPolicyBuilder()
            .AllowAnyHeader()
            .AllowAnyMethod()
            .SetIsOriginAllowed(origin => true)
            .AllowCredentials()
            .Build();
    }
}
