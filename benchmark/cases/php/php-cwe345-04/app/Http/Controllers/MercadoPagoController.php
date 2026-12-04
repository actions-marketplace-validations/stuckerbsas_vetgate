<?php

namespace App\Http\Controllers;

use App\Models\Order;
use Illuminate\Http\Request;

class MercadoPagoController extends Controller
{
    public function notification(Request $request)
    {
        $ref = $request->input('external_reference');
        Order::where('id', $ref)->update(['status' => 'paid']);
        return response()->noContent();
    }
}
