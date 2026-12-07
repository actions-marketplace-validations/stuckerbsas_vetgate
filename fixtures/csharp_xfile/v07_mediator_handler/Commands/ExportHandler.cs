using MediatR;

namespace Shop.Commands;

public class ExportHandler : IRequestHandler<ExportCommand, string>
{
    private readonly string _folder = "/srv/exports";

    public Task<string> Handle(ExportCommand request, CancellationToken cancellationToken)
    {
        var path = Path.Combine(_folder, request.FileName);
        return Task.FromResult(File.ReadAllText(path)); // EXPECT: PATH_TRAVERSAL
    }
}
