<?php
namespace App\Http\Controllers;

use App\Services\OrderService;
use Illuminate\Http\Request;

class OrderController
{
    public function __construct(private OrderService $orders) {}

    public function search(Request $request)
    {
        return $this->orders->find($request->input('ref'));
    }
}
