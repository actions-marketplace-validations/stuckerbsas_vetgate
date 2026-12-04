public class HeaderMiddleware {
    public Task Invoke(HttpContext ctx, RequestDelegate next) {
        ctx.Response.Headers["X-Frame-Options"] = "SAMEORIGIN";
        ctx.Response.Headers.Remove("Server");
        return next(ctx);
    }
}
