<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use MercadoPago\Item;
use MercadoPago\Preference;

class PaymentController extends Controller
{
    public function preference(Request $request)
    {
        $preference = new Preference();
        $items = [];
        foreach ($request->input('items') as $item) {
            $i = new Item();
            $i->title = $item['title'];
            $i->quantity = $item['qty'];
            $i->unit_price = $item['price'];
            $items[] = $i;
        }
        $preference->items = $items;
        $preference->save();
        return response()->json(['id' => $preference->id]);
    }
}
