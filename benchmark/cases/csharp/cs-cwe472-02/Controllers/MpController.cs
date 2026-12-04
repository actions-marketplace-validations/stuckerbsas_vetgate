using MercadoPago.Client.Preference;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

public class MpController : Controller
{
    [HttpPost]
    public async Task<IActionResult> Pay([FromBody] PayRequest dto)
    {
        var req = new PreferenceRequest
        {
            Items = new List<PreferenceItemRequest>
            {
                new PreferenceItemRequest { Title = dto.Title, Quantity = 1, UnitPrice = dto.Total }
            }
        };
        var pref = await new PreferenceClient().CreateAsync(req);
        return Json(pref.InitPoint);
    }
}

public class PayRequest { public string Title { get; set; } = ""; public decimal Total { get; set; } }
