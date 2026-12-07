using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;

namespace App.Middleware
{
    public class SchemaMiddleware
    {
        public const string Key = "app.schema";
        private readonly RequestDelegate _next;

        public SchemaMiddleware(RequestDelegate next) { _next = next; }

        public async Task InvokeAsync(HttpContext context)
        {
            context.Items[Key] = context.Request.Headers["X-Schema"].ToString();
            await _next(context);
        }
    }
}
