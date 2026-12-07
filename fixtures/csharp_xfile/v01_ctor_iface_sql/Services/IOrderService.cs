namespace Shop.Services;

public interface IOrderService
{
    Task<List<string>> FindByCustomerAsync(string customer);
}
