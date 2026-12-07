// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.IO;
using System.Threading.Tasks;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Azure.WebJobs;

namespace VetGate.Fixtures.Sources;

public sealed record OpenFileRequest(string Name, int Page);

public sealed class UploadForm
{
    public string Target { get; set; } = "";
    public int Version { get; set; }
}

// A service: constructor dependencies make it injected, not request data.
public sealed class FolderService
{
    private readonly string _root;
    public FolderService(string root) { _root = root; }
    public string Root => _root;
}

public interface IFileLocator
{
    string Locate(string id);
}

public static class MinimalApis
{
    public static void Map(WebApplication app)
    {
        // The request object is a parameter of type HttpRequest (any name).
        app.MapGet("/q", (HttpRequest incoming) =>
        {
            return File.ReadAllText(incoming.Query["f"]); // EXPECT: PATH_TRAVERSAL
        });

        // Record / DTO declared in the file: its members are request data; numeric members are not.
        app.MapPost("/dto", (OpenFileRequest body) =>
        {
            var page = File.ReadAllText("pages/" + body.Page);
            return File.ReadAllText(body.Name); // EXPECT: PATH_TRAVERSAL
        });

        app.MapPost("/form", (UploadForm form) =>
        {
            File.WriteAllText(form.Target, "x"); // EXPECT: PATH_TRAVERSAL
            File.WriteAllText("v" + form.Version, "x");
        });

        // Injected services and framework objects are not request data.
        app.MapGet("/svc", (FolderService folders, IFileLocator locator, HttpContext http) =>
        {
            var a = File.ReadAllText(folders.Root);
            return File.ReadAllText(locator.Locate("fixed"));
        });
    }
}

public sealed class ReportModel
{
    public string Path { get; set; } = "";
}

[ApiController]
public sealed class ConventionController : ControllerBase
{
    // No [Http*] attribute: a public action of a controller is still an endpoint; a bound model is request data.
    public IActionResult Open(ReportModel model)
    {
        return Ok(File.ReadAllText(model.Path)); // EXPECT: PATH_TRAVERSAL
    }

    public IActionResult Services([FromServices] FolderService folders)
    {
        return Ok(File.ReadAllText(folders.Root));
    }

    // Not a public action: never routed.
    private string Helper(string p) { return p; }
}

public sealed class NoteHub : Hub
{
    public Task Save(string name)
    {
        File.WriteAllText(name, "x"); // EXPECT: PATH_TRAVERSAL
        return Task.CompletedTask;
    }

    public override Task OnConnectedAsync()
    {
        return Task.CompletedTask;
    }
}

public sealed class UploadModel : PageModel
{
    [BindProperty]
    public string Folder { get; set; } = "";

    [BindProperty]
    public int Page { get; set; }

    public string Show()
    {
        var a = File.ReadAllText("pages/" + Page);
        return File.ReadAllText(Folder); // EXPECT: PATH_TRAVERSAL
    }

    public IActionResult OnPost(string name)
    {
        File.Delete(name); // EXPECT: PATH_TRAVERSAL
        return Page();
    }

    public string Render(string name)
    {
        return File.ReadAllText("fixed.txt") + name;
    }
}

public sealed class FileGreeter : Files.FilesBase
{
    public override Task<Reply> Fetch(FetchRequest request, ServerCallContext context)
    {
        var text = File.ReadAllText(request.Path); // EXPECT: PATH_TRAVERSAL
        return Task.FromResult(new Reply());
    }
}

public static class Functions
{
    [FunctionName("Consume")]
    public static void Run([QueueTrigger("jobs")] string item)
    {
        File.Delete(item); // EXPECT: PATH_TRAVERSAL
    }

    public static void NotAFunction(string item)
    {
        File.Delete("fixed.bin");
    }
}
