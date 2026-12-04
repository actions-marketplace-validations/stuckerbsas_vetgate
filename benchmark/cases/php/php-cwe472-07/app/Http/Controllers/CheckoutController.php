<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;

class CheckoutController extends Controller
{
    public function pay(Request $request)
    {
        $product = Product::findOrFail($request->input('product_id'));
        $amount = $product->price_cents * (int) $request->input('qty', 1);
        $intent = \Stripe\PaymentIntent::create([
            'amount' => $amount,
            'currency' => 'usd',
        ]);
        return response()->json(['client_secret' => $intent->client_secret]);
    }
}
