using Shop;
using Xunit;
namespace Shop.Tests;
public class PricingTests {
    [Fact] public void Total_adds_tax() { Assert.Equal(11m, new Pricing().Total(new[] { new Item("a", 10m, 1) })); }
    [Fact] public void Total_empty() { Assert.Equal(0m, new Pricing().Total(new List<Item>())); }
}
public class OrderServiceTests {
    private static OrderService Make(Inventory inv) => new OrderService(new Pricing(), inv);
    [Fact] public void Place_reserves_and_prices() { var inv = new Inventory(); inv.Add("a", 5); Assert.Equal(11m, Make(inv).Place(new List<Item> { new Item("a", 10m, 1) })); Assert.Equal(4, inv.Level("a")); }
    [Fact] public void Place_rejects_out_of_stock() { Assert.Throws<InvalidOperationException>(() => Make(new Inventory()).Place(new List<Item> { new Item("a", 1m, 1) })); }
}
public class ShippingTests {
    [Fact] public void Light_is_flat() { Assert.Equal(5m, new Shipping().Cost(2m)); }
}
