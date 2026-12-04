<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreOrderRequest;
use App\Models\Order;

class OrderController extends Controller
{
    public function store(StoreOrderRequest $request)
    {
        $data = $request->validated();
        $order = Order::create(['user_id' => $request->user()->id, 'product_id' => $data['product_id'], 'total' => $data['total']]);
        return response()->json($order, 201);
    }
}
