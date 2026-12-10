<?php
// FIXTURE-RULES: REFUND_UNBOUNDED, CLIENT_QUANTITY_UNBOUNDED

namespace App\Services;

use Illuminate\Support\Facades\DB;

final class PackageRefunds
{
    // the row is locked, but the amount is never compared with what was paid
    public function refund(int $paymentId, int $amountCents): void
    {
        DB::transaction(function () use ($paymentId, $amountCents) {
            $payment = Payment::query()->whereKey($paymentId)->lockForUpdate()->firstOrFail();
            $payment->increment('refunded_cents', $amountCents); // EXPECT: REFUND_UNBOUNDED
        });
    }

    public function refundSafe(int $paymentId, int $amountCents): void
    {
        DB::transaction(function () use ($paymentId, $amountCents) {
            $payment = Payment::query()->whereKey($paymentId)->lockForUpdate()->firstOrFail();
            if ($payment->refunded_cents + $amountCents > $payment->amount_cents) {
                throw new \RuntimeException('Refund exceeds the paid amount.');
            }
            $payment->increment('refunded_cents', $amountCents);
        });
    }
}

final class StoreTicketOrderRules
{
    public function rules(): array
    {
        return [
            'lines.*.ticket_type' => ['required', 'string'],
            'lines.*.quantity' => ['required', 'integer'], // EXPECT: CLIENT_QUANTITY_UNBOUNDED
        ];
    }

    public function rulesSafe(): array
    {
        return [
            'lines.*.ticket_type' => ['required', 'string'],
            'lines.*.quantity' => ['required', 'integer', 'min:1', 'max:20'],
        ];
    }
}
