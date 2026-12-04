using Microsoft.Extensions.DependencyInjection;

namespace Api;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllers();
        services.AddCors(c => c.AddPolicy("spa", b =>
        {
            b.AllowCredentials();
            b.WithMethods("GET", "POST");
            b.AllowAnyOrigin();
        }));
    }
}
