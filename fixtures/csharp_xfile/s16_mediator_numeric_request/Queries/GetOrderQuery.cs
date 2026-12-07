using MediatR;

namespace Shop.Queries;

public record GetOrderQuery(int Id) : IRequest<string>;
