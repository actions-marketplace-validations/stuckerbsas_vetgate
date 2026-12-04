<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function store(Request $request)
    {
        $order = Order::create([
            'user_id' => auth()->id(),
            'product_id' => $request->product_id,
            'total' => $request->total,
        ]);
        return redirect()->route('orders.show', $order);
    }
}
