// FIXTURE-RULES: MONEY_FLOAT, CHARGE_NO_IDEMPOTENCY, PAID_CALL_UNCAPPED, PAID_CALL_NO_CACHE, BALANCE_LOST_UPDATE, CLIENT_DISCOUNT_UNBOUNDED
using System;
using System.Collections.Generic;
using System.Data.Common;
using System.Threading;
using System.Threading.Tasks;

namespace Fixtures.Money;

public record ChargeRequest(Guid BuyerId, decimal Amount, string? IdempotencyKey);

public class ProrationService
{
    // ---- MONEY_FLOAT
    public decimal Quote(decimal monthlyPrice, int remainingDays, int totalDays, decimal taxRate)
    {
        double remainingFraction = (double)remainingDays / totalDays;
        double unusedCredit = (double)monthlyPrice * remainingFraction; // EXPECT: MONEY_FLOAT
        float salesTax = (float)(unusedCredit * (double)taxRate); // EXPECT: MONEY_FLOAT
        decimal exactCredit = monthlyPrice * remainingDays / totalDays;
        return Math.Round(exactCredit, 2);
    }
}

public class CheckoutService
{
    private readonly IPaymentGateway _paymentGateway;
    private readonly ISmsClient _smsClient;
    private readonly IGeocodingClient _geocodingClient;
    private readonly DbConnection _connection;

    public CheckoutService(IPaymentGateway paymentGateway, ISmsClient smsClient, IGeocodingClient geocodingClient,
        DbConnection connection)
    {
        _paymentGateway = paymentGateway;
        _smsClient = smsClient;
        _geocodingClient = geocodingClient;
        _connection = connection;
    }

    // ---- CHARGE_NO_IDEMPOTENCY
    public async Task<string> SettleAsync(Guid buyerId, decimal total, CancellationToken ct)
    {
        var request = new ChargeRequest(buyerId, total,
            IdempotencyKey: null); // EXPECT: CHARGE_NO_IDEMPOTENCY
        return await _paymentGateway.ChargeCardAsync(request, ct);
    }

    public async Task<string> SettleOnceAsync(Guid orderId, Guid buyerId, decimal total, CancellationToken ct)
    {
        var request = new ChargeRequest(buyerId, total, IdempotencyKey: $"order-{orderId}");
        return await _paymentGateway.ChargeCardAsync(request, ct);
    }

    // ---- PAID_CALL_UNCAPPED
    public async Task AlertAsync(IEnumerable<SensorEvent> events, CancellationToken ct)
    {
        foreach (var ev in events)
        {
            await _smsClient.SendSmsAsync(ev.Phone, $"Bay {ev.Bay}", ct); // EXPECT: PAID_CALL_UNCAPPED
        }
    }

    public async Task AlertCappedAsync(IEnumerable<SensorEvent> events, CancellationToken ct)
    {
        foreach (var ev in events.Take(MaxAlertsPerRun))
        {
            await _smsClient.SendSmsAsync(ev.Phone, $"Bay {ev.Bay}", ct);
        }
    }

    private const int MaxAlertsPerRun = 50;

    // ---- PAID_CALL_NO_CACHE
    public async Task<GeoPoint> LocateAsync(string address, CancellationToken ct)
    {
        return await _geocodingClient.GeocodeAddressAsync(address, ct); // EXPECT: PAID_CALL_NO_CACHE
    }

    // ---- BALANCE_LOST_UPDATE
    public async Task SetBalanceAsync(Guid voucherId, decimal newBalance)
    {
        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = "UPDATE vouchers SET remaining_balance = @balance WHERE voucher_id = @id"; // EXPECT: BALANCE_LOST_UPDATE
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task DeductAsync(Guid voucherId, decimal amount)
    {
        await using var cmd = _connection.CreateCommand();
        cmd.CommandText = "UPDATE vouchers SET remaining_balance = remaining_balance - @amount WHERE voucher_id = @id AND remaining_balance >= @amount";
        await cmd.ExecuteNonQueryAsync();
    }

    // ---- CLIENT_DISCOUNT_UNBOUNDED
    public decimal Invoice(int units, decimal unitRate, decimal discountPct)
    {
        return Math.Round(units * unitRate * (1m - discountPct), 2); // EXPECT: CLIENT_DISCOUNT_UNBOUNDED
    }

    public decimal InvoiceBounded(int units, decimal unitRate, decimal discountPct)
    {
        if (discountPct < 0m || discountPct > 0.3m) throw new ArgumentOutOfRangeException(nameof(discountPct));
        return Math.Round(units * unitRate * (1m - discountPct), 2);
    }
}

public record SensorEvent(string Phone, string Bay);
public record GeoPoint(double Lat, double Lng);
public interface IPaymentGateway { Task<string> ChargeCardAsync(ChargeRequest r, CancellationToken ct); }
public interface ISmsClient { Task SendSmsAsync(string to, string body, CancellationToken ct); }
public interface IGeocodingClient { Task<GeoPoint> GeocodeAddressAsync(string a, CancellationToken ct); }
