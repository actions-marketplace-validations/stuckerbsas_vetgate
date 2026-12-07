namespace Shop;
public record Item(string Sku, decimal Price, int Qty);
public interface IPricing { decimal Total(IEnumerable<Item> items); }
public class Pricing : IPricing {
    public decimal Total(IEnumerable<Item> items) => items.Sum(i => Line(i)) + Tax(items.Sum(i => Line(i)));
    private decimal Line(Item i) => i.Price * i.Qty;
    private decimal Tax(decimal net) => net * 0.1m;
}
public class Inventory {
    private readonly Dictionary<string, int> _stock = new();
    public void Add(string sku, int n) { _stock[sku] = _stock.GetValueOrDefault(sku) + n; }
    public bool Reserve(string sku, int n) { if (_stock.GetValueOrDefault(sku) < n) return false; _stock[sku] -= n; return true; }
    public int Level(string sku) => _stock.GetValueOrDefault(sku);
}
public class OrderService {
    private readonly IPricing _pricing; private readonly Inventory _inv;
    public OrderService(IPricing pricing, Inventory inv) { _pricing = pricing; _inv = inv; }
    public decimal Place(List<Item> items) {
        foreach (var i in items) if (!_inv.Reserve(i.Sku, i.Qty)) throw new InvalidOperationException("stock");
        return _pricing.Total(items);
    }
    public decimal Quote(List<Item> items) => _pricing.Total(items);
}
public class Shipping {
    public decimal Cost(decimal weight) => weight > 10 ? Heavy(weight) : 5m;
    private decimal Heavy(decimal w) => 5m + (w - 10) * 0.5m;
}
