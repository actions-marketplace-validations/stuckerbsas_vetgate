<?php

namespace App\Http\Controllers;

use App\Models\Coupon;
use Illuminate\Http\Request;

class CouponController extends Controller
{
    public function apply(Request $request)
    {
        $affected = Coupon::where('code', $request->input('code'))
            ->whereColumn('times_used', '<', 'max_uses')
            ->increment('times_used');
        if (!$affected) {
            return response()->json(['error' => 'invalid'], 422);
        }
        return response()->json(['ok' => true]);
    }
}
