// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED, COUPON_REUSE_RACE
using Microsoft.AspNetCore.Mvc;
using Stripe;
using Stripe.Checkout;

[ApiController]
[Route("api/checkout")]
public class CheckoutController : ControllerBase
{
    private readonly ShopDb _db;

    [HttpPost("session")]
    public async Task<IActionResult> CreateSession([FromBody] CheckoutRequest req)
    {
        var options = new SessionCreateOptions
        {
            LineItems = req.Items.Select(i => new SessionLineItemOptions
            {
                PriceData = new SessionLineItemPriceDataOptions
                {
                    UnitAmount = (long)(i.UnitPrice * 100), // EXPECT: CLIENT_TRUSTED_PRICE
                    Currency = "usd",
                },
                Quantity = i.Quantity,
            }).ToList(),
        };
        var session = await new SessionService().CreateAsync(options);
        return Ok(session.Url);
    }

    [HttpPost("intent")]
    public async Task<IActionResult> CreateIntent([FromBody] PayRequest body)
    {
        var amount = body.Amount;
        var intent = await new PaymentIntentService().CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = amount, // EXPECT: CLIENT_TRUSTED_PRICE
            Currency = "usd",
        });
        return Ok(intent.ClientSecret);
    }

    [HttpPost("safe-session")]
    public async Task<IActionResult> SafeSession([FromBody] CheckoutRequest req)
    {
        var lines = new List<SessionLineItemOptions>();
        foreach (var i in req.Items)
        {
            var product = await _db.Products.FindAsync(i.ProductId); // SAFE: price reloaded from the DB
            lines.Add(new SessionLineItemOptions
            {
                PriceData = new SessionLineItemPriceDataOptions { UnitAmount = (long)(product.Price * 100) },
                Quantity = i.Quantity,
            });
        }
        var session = await new SessionService().CreateAsync(new SessionCreateOptions { LineItems = lines });
        return Ok(session.Url);
    }

    [HttpPost("quantity-only")]
    public async Task<IActionResult> QuantityOnly([FromBody] CheckoutRequest req)
    {
        var options = new PaymentIntentCreateOptions { Amount = 1500 * req.Quantity, Currency = "usd" }; // SAFE: only quantity from the client
        return Ok(await new PaymentIntentService().CreateAsync(options));
    }
}

public class OrdersController : ControllerBase
{
    private readonly ShopDb _db;

    [HttpPost("api/orders")]
    public async Task<IActionResult> PlaceOrder([FromBody] OrderDto dto)
    {
        var order = new Order { ProductId = dto.ProductId, Total = dto.Total }; // EXPECT: CLIENT_TRUSTED_PRICE
        _db.Orders.Add(order);
        await _db.SaveChangesAsync();
        return Ok(order.Id);
    }

    [HttpPost("api/orders/checked")]
    public async Task<IActionResult> PlaceChecked([FromBody] OrderDto dto)
    {
        var expected = await _pricing.QuoteAsync(dto.ProductId);
        if (dto.Total != expected) return BadRequest(); // SAFE: compared against the server price
        _db.Orders.Add(new Order { ProductId = dto.ProductId, Total = dto.Total });
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpGet("api/orders")]
    public IActionResult List([FromQuery] int page) => Ok(_db.Orders.OrderBy(o => o.Id).Skip(page * 20).Take(20)); // SAFE: no money input
}

[ApiController]
public class PaymentsWebhookController : ControllerBase
{
    private readonly ShopDb _db;

    [HttpPost("webhooks/mercadopago")]
    public async Task<IActionResult> MercadoPagoNotification([FromBody] MpNotification body)
    {
        var order = await _db.Orders.FirstAsync(o => o.ExternalRef == body.Data.ExternalReference);
        order.Status = "paid"; // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("webhooks/mp-late")]
    public async Task<IActionResult> MpLateFetch([FromBody] MpNotification body)
    {
        var order = await _db.Orders.FirstAsync(o => o.ExternalRef == body.Data.Id);
        order.Status = OrderStatus.Approved; // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
        var payment = await new PaymentClient().GetAsync(long.Parse(body.Data.Id));
        await _db.SaveChangesAsync();
        return Ok();
    }

    [HttpPost("webhooks/mp-fetch")]
    public async Task<IActionResult> MpFetchFirst([FromBody] MpNotification body)
    {
        var payment = await new PaymentClient().GetAsync(long.Parse(body.Data.Id));
        if (payment.Status != "approved") return Ok();
        var order = await _db.Orders.FirstAsync(o => o.ExternalRef == payment.ExternalReference);
        order.Status = "paid"; // SAFE: status from the provider API, fetched first
        await _db.SaveChangesAsync();
        return Ok();
    }
}

public class CouponService
{
    private readonly ShopDb _db;

    public async Task Redeem(string code)
    {
        var coupon = await _db.Coupons.FirstOrDefaultAsync(c => c.Code == code);
        if (coupon == null || coupon.IsUsed) throw new InvalidOperationException("used");
        coupon.IsUsed = true; // EXPECT: COUPON_REUSE_RACE
        await _db.SaveChangesAsync();
    }

    public async Task<bool> RedeemAtomic(string code)
    {
        var coupon = await _db.Coupons.FirstOrDefaultAsync(c => c.Code == code);
        if (coupon == null || coupon.IsUsed) return false;
        var rows = await _db.Database.ExecuteSqlInterpolatedAsync(
            $"UPDATE Coupons SET IsUsed = 1 WHERE Id = {coupon.Id} AND IsUsed = 0"); // SAFE: conditional update
        return rows == 1;
    }
}

[ApiController]
public class PurchaseController : ControllerBase
{
    [HttpPost("api/purchase")]
    public async Task<IActionResult> Buy([FromBody] BuyRequest req)
    {
        if (req.Amount <= 0) return BadRequest(); // range check against a literal: not a price check
        var lines = req.Items.Where(i => i.Quantity > 0).ToList(); // the request's own items, not the catalog
        var intent = await new PaymentIntentService().CreateAsync(new PaymentIntentCreateOptions
        {
            Amount = req.Amount, // EXPECT: CLIENT_TRUSTED_PRICE
            Currency = "usd",
        });
        return Ok(intent.ClientSecret);
    }
}
