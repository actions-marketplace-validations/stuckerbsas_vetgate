<?php
namespace App\Repositories;

use Illuminate\Support\Facades\DB;

class OrderRepository
{
    public function byReference($ref)
    {
        return DB::select("SELECT * FROM orders WHERE reference = '" . $ref . "'"); // EXPECT: SQL_INJ
    }
}
