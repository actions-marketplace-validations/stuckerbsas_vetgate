<?php

namespace App\Services;

use App\Models\Coupon;

class CouponService
{
    public function redeem(string $code)
    {
        $coupon = Coupon::where('code', $code)->firstOrFail();
        if ($coupon->used) {
            throw new \RuntimeException('already used');
        }
        $coupon->used = true;
        $coupon->times_used = $coupon->times_used + 1;
        $coupon->save();
        return $coupon;
    }
}
