<?php
namespace App\Search;

use Illuminate\Support\Facades\DB;

class ProductSearch
{
    public function run(SearchFilter $filter)
    {
        return DB::select("SELECT * FROM products WHERE name LIKE '%" . $filter->term . "%'"); // EXPECT: SQL_INJ
    }
}
