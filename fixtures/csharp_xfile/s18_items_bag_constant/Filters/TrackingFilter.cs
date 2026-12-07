using Microsoft.AspNetCore.Mvc.Filters;

namespace Shop.Filters;

public class TrackingFilter : IActionFilter
{
    public const string CampaignKey = "tracking.campaign";

    public void OnActionExecuting(ActionExecutingContext context)
    {
        var requested = context.HttpContext.Request.Query["campaign"].ToString();
        var known = new[] { "spring", "summer", "winter" };
        context.HttpContext.Items[CampaignKey] = known.Contains(requested) ? requested : "none";
    }

    public void OnActionExecuted(ActionExecutedContext context)
    {
    }
}
