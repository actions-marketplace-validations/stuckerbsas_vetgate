using Microsoft.AspNetCore.Mvc;
using PayPalCheckoutSdk.Orders;

namespace Shop.Controllers;

public class PayPalController : Controller
{
    private readonly PayPalClientFactory _clients;
    public PayPalController(PayPalClientFactory c) => _clients = c;

    [HttpPost]
    public async Task<IActionResult> CreateOrder([FromBody] PaymentDto dto)
    {
        var request = new OrdersCreateRequest();
        request.RequestBody(new OrderRequest
        {
            CheckoutPaymentIntent = "CAPTURE",
            PurchaseUnits = new List<PurchaseUnitRequest>
            {
                new PurchaseUnitRequest { AmountWithBreakdown = new AmountWithBreakdown { CurrencyCode = "USD", Value = dto.Amount.ToString("F2") } }
            }
        });
        var response = await _clients.Create().Execute(request);
        return Ok(response.Result<Order>().Id);
    }
}

public class PaymentDto { public decimal Amount { get; set; } }
