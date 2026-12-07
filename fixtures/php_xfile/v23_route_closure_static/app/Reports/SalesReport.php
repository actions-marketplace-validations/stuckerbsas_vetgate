<?php
namespace App\Reports;

use Illuminate\Support\Facades\DB;

class SalesReport
{
    public static function run($column)
    {
        return DB::select("SELECT * FROM sales ORDER BY $column"); // EXPECT: SQL_INJ
    }
}
