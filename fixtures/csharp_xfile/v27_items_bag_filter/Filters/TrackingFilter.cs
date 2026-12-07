using Microsoft.AspNetCore.Mvc.Filters;

namespace Shop.Filters;

public class TrackingFilter : IActionFilter
{
    public const string CampaignKey = "tracking.campaign";

    public void OnActionExecuting(ActionExecutingContext context)
    {
        var campaign = context.HttpContext.Request.Query["campaign"].ToString();
        if (!string.IsNullOrEmpty(campaign))
        {
            context.HttpContext.Items[CampaignKey] = campaign;
        }
    }

    public void OnActionExecuted(ActionExecutedContext context)
    {
    }
}
