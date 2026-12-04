using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;

namespace Api;

public static class AuthSetup
{
    public static IServiceCollection AddApiAuth(this IServiceCollection services, string authority)
    {
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
        {
            o.Authority = authority;
            o.SaveToken = true;
            o.RequireHttpsMetadata = false;
        });
        return services;
    }
}
