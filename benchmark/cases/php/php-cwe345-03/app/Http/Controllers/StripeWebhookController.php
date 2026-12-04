<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class StripeWebhookController extends Controller
{
    public function handle(Request $request)
    {
        $payload = $request->json()->all();
        $order = Order::where('payment_ref', $payload['data']['object']['id'])->first();
        $order->status = 'paid';
        $order->save();
        return response('ok');
    }
}
