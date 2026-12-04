<?php

namespace App\Http\Controllers;

use App\Models\Order;
use App\Models\Product;
use Illuminate\Http\Request;

class OrderController extends Controller
{
    public function store(Request $request)
    {
        $product = Product::findOrFail($request->product_id);
        if ($request->total != $product->price) {
            abort(422, 'price mismatch');
        }
        return Order::create(['product_id' => $product->id, 'total' => $product->price]);
    }
}
