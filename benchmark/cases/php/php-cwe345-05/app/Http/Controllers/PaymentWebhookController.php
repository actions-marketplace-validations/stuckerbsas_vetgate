<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;
use MercadoPago\Client\Payment\PaymentClient;

class PaymentWebhookController extends Controller
{
    public function notify(Request $request)
    {
        $order = Order::findOrFail($request->input('order_id'));
        $order->status = 'approved';
        $order->save();
        $payment = (new PaymentClient())->get($request->input('data_id'));
        logger()->info('payment status ' . $payment->status);
        return response('ok');
    }
}
