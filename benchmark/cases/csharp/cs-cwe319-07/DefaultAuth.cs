using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace Api;

public static class DefaultAuth
{
    public static void Add(IServiceCollection s, IConfiguration c)
    {
        s.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
         .AddJwtBearer(o => { o.Authority = c["Auth:Authority"]; o.Audience = c["Auth:Audience"]; });
    }
}
