<?php

namespace App\Http\Controllers;

use App\Models\Coupon;

class PriceController extends Controller
{
    public function preview(string $code, int $cents)
    {
        $coupon = Coupon::where('code', $code)->first();
        $off = $coupon && $coupon->times_used < $coupon->max_uses ? $coupon->percent : 0;
        return response()->json(['total' => (int) round($cents * (100 - $off) / 100)]);
    }
}
