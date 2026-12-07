using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Shop.Pages;

public class DownloadModel : PageModel
{
    private readonly IDocumentStore _documents;

    public string Content { get; private set; } = "";

    public DownloadModel(IDocumentStore documents)
    {
        _documents = documents;
    }

    public void OnGet(string document)
    {
        Content = _documents.Load(document);
    }
}
