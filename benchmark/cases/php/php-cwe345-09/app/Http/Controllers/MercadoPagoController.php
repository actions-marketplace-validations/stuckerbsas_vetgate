<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use MercadoPago\Client\Payment\PaymentClient;

class MercadoPagoController extends Controller
{
    public function notification(Request $request)
    {
        $payment = (new PaymentClient())->get($request->input('data_id'));
        if ($payment->status === 'approved') {
            Order::where('id', $payment->external_reference)->update(['status' => 'paid']);
        }
        return response()->noContent();
    }
}
