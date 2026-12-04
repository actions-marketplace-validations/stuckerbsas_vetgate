public class HeaderMiddleware {
    public Task Invoke(HttpContext ctx, RequestDelegate next) {
        ctx.Response.Headers.Remove("X-Frame-Options");
        return next(ctx);
    }
}
