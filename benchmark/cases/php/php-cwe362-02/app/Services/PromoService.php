<?php

namespace App\Services;

use App\Models\Coupon;
use Illuminate\Support\Facades\DB;

class PromoService
{
    public function redeem(string $code, int $userId): float
    {
        return DB::transaction(function () use ($code) {
            $coupon = Coupon::where('code', $code)->lockForUpdate()->first();
            if (!$coupon || $coupon->times_used >= $coupon->max_uses) {
                throw new \RuntimeException('invalid coupon');
            }
            $coupon->times_used = $coupon->times_used + 1;
            $coupon->save();
            return $coupon->discount;
        });
    }
}
