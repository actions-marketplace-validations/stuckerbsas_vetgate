<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

Route::post('/payments/notify', function (Request $request) {
    $payload = $request->getContent();
    $expected = hash_hmac('sha256', $payload, config('services.pay.webhook_secret'));
    if (!hash_equals($expected, (string) $request->header('X-Signature'))) {
        abort(401);
    }
    DB::table('orders')->where('id', $request->input('order_id'))->update(['status' => 'paid']);
    return response()->json(['ok' => true]);
});
