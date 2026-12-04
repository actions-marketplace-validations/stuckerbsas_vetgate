<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class CheckoutController extends Controller
{
    public function pay(Request $request)
    {
        \Stripe\Stripe::setApiKey(config('services.stripe.secret'));
        $intent = \Stripe\PaymentIntent::create([
            'amount' => $request->input('amount'),
            'currency' => 'usd',
            'metadata' => ['cart' => $request->input('cart_id')],
        ]);
        return response()->json(['client_secret' => $intent->client_secret]);
    }
}
