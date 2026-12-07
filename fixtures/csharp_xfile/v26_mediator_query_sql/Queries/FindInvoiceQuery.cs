using MediatR;

namespace Shop.Queries;

public class FindInvoiceQuery : IRequest<string>
{
    public string Number { get; set; } = "";
}
