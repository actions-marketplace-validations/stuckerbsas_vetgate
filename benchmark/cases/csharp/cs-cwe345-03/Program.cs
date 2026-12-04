var app = WebApplication.CreateBuilder(args).Build();

app.MapPost("/mp/notify", async (MpNotification body, ShopDb db) =>
{
    var order = await db.Orders.FindAsync(body.ExternalReference);
    if (order is not null && body.Status == "approved")
    {
        order.OrderStatus = OrderStatus.Approved;
        await db.SaveChangesAsync();
    }
    return Results.Ok();
});

app.Run();

public record MpNotification(int ExternalReference, string Status);
