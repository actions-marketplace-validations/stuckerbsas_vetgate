using Microsoft.AspNetCore.Builder;

namespace Web;

public class Startup3
{
    private readonly IConfiguration _cfg;
    public Startup3(IConfiguration cfg) { _cfg = cfg; }

    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (_cfg.GetValue<bool>("Diagnostics:Verbose"))
        {
            app.UseDeveloperExceptionPage();
        }
        app.UseRouting();
    }
}
