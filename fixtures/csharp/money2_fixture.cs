// FIXTURE-RULES: WEBHOOK_REPLAY_CREDIT, REFUND_UNBOUNDED, CLIENT_DISCOUNT_UNBOUNDED
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Fixtures.Money2;

[ApiController]
[Route("webhooks/adyen")]
public class AdyenNotificationController : ControllerBase
{
    private readonly AppDb _db;
    public AdyenNotificationController(AppDb db) => _db = db;

    // a redelivered notification credits the card again
    [HttpPost]
    public async Task<IActionResult> Receive([FromBody] Notification n, CancellationToken ct)
    {
        var topUp = await _db.TopUps.SingleAsync(t => t.Id == n.TopUpId, ct);
        await _db.Cards
            .Where(c => c.Id == topUp.CardId)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.BalanceMinor, c => c.BalanceMinor + topUp.AmountMinor), ct); // EXPECT: WEBHOOK_REPLAY_CREDIT
        return Ok("[accepted]");
    }
}

[ApiController]
[Route("refunds")]
public class RefundsController : ControllerBase
{
    private readonly IPaymentGateway _gateway;
    public RefundsController(IPaymentGateway gateway) => _gateway = gateway;

    [HttpPost]
    public async Task<IActionResult> Create([FromBody] RefundRequest request, CancellationToken ct)
    {
        var result = await _gateway.RefundAsync(request.TransactionId, request.Amount, ct); // EXPECT: REFUND_UNBOUNDED
        return Ok(result);
    }
}

public class SignupService
{
    public decimal Price(decimal listPrice, SignupRequest request)
    {
        var discount = Math.Round(listPrice * request.DiscountPercent / 100m, 2); // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
        return listPrice - discount;
    }

    public decimal PriceSafe(decimal listPrice, SignupRequest request)
    {
        var pct = Math.Clamp(request.DiscountPercent, 0m, 30m);
        var discount = Math.Round(listPrice * pct / 100m, 2);
        return listPrice - discount;
    }
}
