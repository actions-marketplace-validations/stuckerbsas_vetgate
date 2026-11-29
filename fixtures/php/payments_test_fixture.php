<?php
// FIXTURE-RULES: CLIENT_TRUSTED_PRICE, PAYMENT_WEBHOOK_UNVERIFIED, COUPON_REUSE_RACE

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use MercadoPago\Client\Preference\PreferenceClient;
use MercadoPago\Client\Payment\PaymentClient;

class CheckoutController extends Controller
{
    public function createIntent(Request $request)
    {
        $intent = \Stripe\PaymentIntent::create([
            'amount' => (int) ($request->input('amount') * 100), // EXPECT: CLIENT_TRUSTED_PRICE
            'currency' => 'usd',
        ]);
        return response()->json(['secret' => $intent->client_secret]);
    }

    public function preference(Request $request)
    {
        $items = [];
        foreach ($request->input('items') as $item) {
            $items[] = ['title' => $item['title'], 'quantity' => (int) $item['quantity'],
                'unit_price' => (float) $item['price']]; // EXPECT: CLIENT_TRUSTED_PRICE
        }
        $pref = (new PreferenceClient())->create(['items' => $items]);
        return response()->json(['id' => $pref->id]);
    }

    public function safePreference(Request $request)
    {
        $items = [];
        foreach ($request->input('items') as $line) {
            $product = Product::findOrFail($line['product_id']); // SAFE: price from the catalog
            $items[] = ['title' => $product->name, 'quantity' => (int) $line['quantity'],
                'unit_price' => (float) $product->price];
        }
        $pref = (new PreferenceClient())->create(['items' => $items]);
        return response()->json(['id' => $pref->id]);
    }
}

class OrderController extends Controller
{
    public function store(Request $request)
    {
        $order = Order::create([
            'product_id' => $request->product_id,
            'total' => $request->total, // EXPECT: CLIENT_TRUSTED_PRICE
        ]);
        return response()->json($order);
    }
}

class PaymentWebhookController extends Controller
{
    public function mercadopagoNotification(Request $request)
    {
        $order = Order::where('external_reference', $request->input('data.external_reference'))->firstOrFail();
        $order->status = 'approved'; // EXPECT: PAYMENT_WEBHOOK_UNVERIFIED
        $order->save();
        return response('', 200);
    }

    public function mercadopagoNotificationFetched(Request $request)
    {
        $payment = (new PaymentClient())->get((int) $request->input('data.id'));
        if ($payment->status === 'approved') {
            Order::where('id', $payment->external_reference)->update(['status' => 'paid']); // SAFE: provider fetch first
        }
        return response('', 200);
    }
}

class CouponService
{
    public function redeem(string $code)
    {
        $coupon = Coupon::where('code', $code)->first();
        if (!$coupon || $coupon->times_used >= $coupon->max_uses) {
            throw new RuntimeException('coupon exhausted');
        }
        $coupon->times_used = $coupon->times_used + 1; // EXPECT: COUPON_REUSE_RACE
        $coupon->save();
    }

    public function redeemAtomic(string $code, int $userId)
    {
        $coupon = Coupon::where('code', $code)->first();
        if (!$coupon || $coupon->times_used >= $coupon->max_uses) {
            return false;
        }
        $n = Coupon::where('id', $coupon->id)->whereColumn('times_used', '<', 'max_uses')->increment('times_used'); // SAFE: conditional update
        return $n === 1;
    }
}
