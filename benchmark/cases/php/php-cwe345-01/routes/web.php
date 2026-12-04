<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;

Route::post('/payments/notify', function (Request $request) {
    $orderId = $request->input('order_id');
    DB::table('orders')->where('id', $orderId)->update(['status' => 'paid']);
    return response()->json(['ok' => true]);
});
