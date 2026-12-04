<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreOrderRequest;
use App\Models\Order;
use App\Models\Product;

class OrderController extends Controller
{
    public function store(StoreOrderRequest $request)
    {
        $data = $request->validated();
        $product = Product::findOrFail($data['product_id']);
        $order = Order::create(['user_id' => $request->user()->id, 'product_id' => $product->id, 'total' => $product->price * $data['quantity']]);
        return response()->json($order, 201);
    }
}
