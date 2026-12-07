<?php
namespace App\Data;

use Illuminate\Support\Facades\DB;

class CartRepo
{
    public function find(int $cart)
    {
        return DB::select("SELECT * FROM carts WHERE id = $cart");
    }
}
