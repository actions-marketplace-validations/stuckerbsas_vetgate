using Microsoft.AspNetCore.Authentication.JwtBearer;

namespace Api;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllers();
        services.Configure<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme, opt =>
        {
            opt.MetadataAddress = "http://sts.internal/.well-known/openid-configuration";
            opt.RequireHttpsMetadata = false;
        });
    }
}
