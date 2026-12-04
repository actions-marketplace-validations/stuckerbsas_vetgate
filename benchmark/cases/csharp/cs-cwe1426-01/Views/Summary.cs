using Microsoft.AspNetCore.Html;
using Microsoft.Extensions.AI;

namespace Shop.Web.Views;

public class Summary
{
    private readonly IChatClient _chat;
    public Summary(IChatClient chat) { _chat = chat; }

    public async Task<IHtmlContent> RenderAsync(string review)
    {
        var resp = await _chat.GetResponseAsync("Summarise as HTML: " + review);
        return new HtmlString(resp.Text);
    }
}
