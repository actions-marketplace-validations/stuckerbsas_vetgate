namespace Shop.Data;

public interface IProductRepository
{
    Task<List<Product>> SearchAsync(string term);
}
