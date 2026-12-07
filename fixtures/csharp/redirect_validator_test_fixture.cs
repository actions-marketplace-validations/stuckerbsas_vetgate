// FIXTURE-RULES: OPEN_REDIRECT
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.RedirectValidator;

public sealed class LoginInputModel
{
    public string ReturnUrl { get; set; } = "";
}

public interface IInteraction
{
    Task<object?> GetAuthorizationContextAsync(string returnUrl);
}

public sealed class AccountController : Controller
{
    private readonly IInteraction _interaction;

    public AccountController(IInteraction interaction) { _interaction = interaction; }

    // The identity provider returns null for a return URL that no registered client allows; the redirect only
    // happens when it returned a context.
    [HttpPost("login")]
    public async Task<IActionResult> Login(LoginInputModel model)
    {
        var context = await _interaction.GetAuthorizationContextAsync(model.ReturnUrl);
        if (context != null)
        {
            return Redirect(model.ReturnUrl);
        }
        return Redirect("~/");
    }

    [HttpPost("login-pattern")]
    public async Task<IActionResult> LoginPattern(LoginInputModel model)
    {
        var context = await _interaction.GetAuthorizationContextAsync(model.ReturnUrl);
        if (context is not null)
        {
            return Redirect(model.ReturnUrl);
        }
        return Redirect("~/");
    }

    // Without the validator the model's URL goes straight to the redirect.
    [HttpPost("unchecked")]
    public IActionResult Unchecked(LoginInputModel model)
    {
        return Redirect(model.ReturnUrl); // EXPECT: OPEN_REDIRECT
    }

    // A validator result that is ignored protects nothing.
    [HttpPost("ignored")]
    public async Task<IActionResult> Ignored(LoginInputModel model)
    {
        var context = await _interaction.GetAuthorizationContextAsync(model.ReturnUrl);
        if (context == null)
        {
            model.ReturnUrl = model.ReturnUrl.Trim();
        }
        return Redirect(model.ReturnUrl); // EXPECT: OPEN_REDIRECT
    }
}
