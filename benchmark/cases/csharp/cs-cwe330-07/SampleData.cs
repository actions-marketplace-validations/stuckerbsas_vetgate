namespace Testing;

public class SampleData
{
    private readonly Random _r = new Random(42);

    public IEnumerable<Customer> Customers(int n)
    {
        for (int i = 0; i < n; i++)
            yield return new Customer { Name = "Customer " + i, Age = _r.Next(18, 80) };
    }

    public T Pick<T>(IList<T> items) => items[_r.Next(items.Count)];
}

public class Customer { public string Name { get; set; } = ""; public int Age { get; set; } }
