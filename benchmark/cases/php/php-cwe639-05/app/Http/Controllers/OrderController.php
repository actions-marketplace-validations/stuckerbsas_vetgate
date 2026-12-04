<?php

namespace App\Http\Controllers;

class OrderController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function show($id)
    {
        $order = auth()->user()->orders()->findOrFail($id);
        return view('orders.show', ['order' => $order]);
    }
}
