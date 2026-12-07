using MediatR;

namespace Shop.Commands;

public record ExportCommand(string FileName) : IRequest<string>;
