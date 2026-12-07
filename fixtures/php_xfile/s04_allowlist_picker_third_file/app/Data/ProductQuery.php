<?php
namespace App\Data;

use Illuminate\Support\Facades\DB;

class ProductQuery
{
    public function sorted($column)
    {
        return DB::select("SELECT * FROM products ORDER BY " . $column);
    }
}
