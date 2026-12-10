// FIXTURE-RULES: MONEY_FLOAT, REFUND_UNBOUNDED
using Microsoft.EntityFrameworkCore;

namespace Payroll.Fixtures;

public sealed class Employee
{
    public int Id { get; init; }
    public double HourlyRate { get; init; } // EXPECT: MONEY_FLOAT
    public decimal DailyRate { get; init; }
    public double OvertimeFactor { get; init; }
}

public sealed class RefundStore
{
    private readonly AppDb _db;

    public RefundStore(AppDb db) => _db = db;

    public async Task<int> AddRefund(Guid paymentId, decimal amount, CancellationToken ct)
    {
        return await _db.Payments
            .Where(p => p.Id == paymentId)
            .ExecuteUpdateAsync(s => s.SetProperty(p => p.RefundedAmount, p => p.RefundedAmount + amount), ct); // EXPECT: REFUND_UNBOUNDED
    }

    public async Task<int> AddRefundSafe(Guid paymentId, decimal amount, CancellationToken ct)
    {
        return await _db.Payments
            .Where(p => p.Id == paymentId && p.Amount - p.RefundedAmount >= amount)
            .ExecuteUpdateAsync(s => s.SetProperty(p => p.RefundedAmount, p => p.RefundedAmount + amount), ct);
    }
}
