<?php
// FIXTURE-RULES: REFUND_UNBOUNDED, CLIENT_BILLING_TERM, CURRENCY_MINOR_UNITS

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class BookingRefundController
{
    // any positive amount is refunded, never compared with what was captured
    public function refund(Request $request, int $id)
    {
        $amountCents = (int) $request->input('amount_cents');
        $payment = BookingPayment::findOrFail($id);
        $result = $this->gateway->refund($payment->transaction_id, $amountCents); // EXPECT: REFUND_UNBOUNDED
        return response()->json($result);
    }

    public function refundSafe(Request $request, int $id)
    {
        $amountCents = (int) $request->input('amount_cents');
        $payment = BookingPayment::findOrFail($id);
        if ($amountCents > $payment->captured_cents - $payment->refunded_cents) {
            abort(422);
        }
        $result = $this->gateway->refund($payment->transaction_id, $amountCents);
        return response()->json($result);
    }

    // the trial length comes from the request with no upper bound
    public function subscribe(Request $request)
    {
        $data = $request->validate(['plan' => ['required'], 'trial_days' => ['nullable', 'integer', 'min:0']]);
        $trialDays = (int) ($data['trial_days'] ?? 14); // EXPECT: CLIENT_BILLING_TERM
        $request->user()->newSubscription('default', $data['plan'])->trialDays($trialDays)->create();
    }

    public function subscribeSafe(Request $request)
    {
        $data = $request->validate(['plan' => ['required']]);
        $trialDays = (int) $this->plans[$data['plan']]['trial_days'];
        $request->user()->newSubscription('default', $data['plan'])->trialDays($trialDays)->create();
    }
}

class TicketPaymentIntentFactory
{
    // every currency is multiplied by 100, JPY included
    public function create(Reservation $reservation): array
    {
        $currency = strtolower($reservation->getCurrency());
        return [
            'amount' => $this->toMinor($reservation->getTotal()),
            'currency' => $currency,
        ];
    }

    private function toMinor(string $amount): int
    {
        return (int) bcmul($amount, '100', 0); // EXPECT: CURRENCY_MINOR_UNITS
    }
}
