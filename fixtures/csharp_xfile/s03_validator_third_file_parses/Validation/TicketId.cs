namespace Shop.Validation;

public static class TicketId
{
    public static string Normalize(string raw)
    {
        var number = long.Parse(raw.Trim());
        return number.ToString();
    }
}
