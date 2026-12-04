<?php

namespace App\Http\Controllers;

use App\Models\Cart;
use App\Models\Coupon;

class CartController extends Controller
{
    public function applyCoupon(string $code)
    {
        $cart = Cart::current();
        $coupon = Coupon::where('code', $code)->first();
        if ($coupon === null || $coupon->times_used >= $coupon->max_uses) {
            return back()->withErrors('Invalid coupon');
        }
        $cart->discount = $coupon->percent;
        $cart->save();
        $coupon->times_used = $coupon->times_used + 1;
        $coupon->save();
        return back();
    }
}
