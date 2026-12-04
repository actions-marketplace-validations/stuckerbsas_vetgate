using Microsoft.AspNetCore.Builder;

namespace Web;

public class Startup4
{
    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment()) app.UseDeveloperExceptionPage();
        else app.UseExceptionHandler("/Home/Error");
        app.UseRouting();
    }
}
