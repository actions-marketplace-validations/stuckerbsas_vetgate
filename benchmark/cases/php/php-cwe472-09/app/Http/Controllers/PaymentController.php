<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;

class PaymentController extends Controller
{
    public function charge(Request $request)
    {
        $total = 0;
        foreach ($request->input('lines') as $line) {
            $p = Product::findOrFail($line['id']);
            $total += $p->price_cents * (int) $line['qty'];
        }
        return \Stripe\PaymentIntent::create(['amount' => $total, 'currency' => 'eur']);
    }
}
