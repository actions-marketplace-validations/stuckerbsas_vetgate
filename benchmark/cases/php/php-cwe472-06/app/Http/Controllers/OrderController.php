<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function store(Request $request)
    {
        $order = Order::create(['total' => $request->total, 'note' => $request->note]);
        return response()->json($order, 201);
    }
}
