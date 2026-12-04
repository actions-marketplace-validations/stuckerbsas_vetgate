<?php

namespace App\Http\Controllers;

use App\Models\Coupon;
use Illuminate\Http\Request;

class CouponController extends Controller
{
    public function apply(Request $request)
    {
        $coupon = Coupon::where('code', $request->input('code'))->first();
        if (!$coupon || $coupon->times_used >= $coupon->max_uses) {
            return response()->json(['error' => 'invalid'], 422);
        }
        $coupon->times_used = $coupon->times_used + 1;
        $coupon->save();
        return response()->json(['discount' => $coupon->percent]);
    }
}
