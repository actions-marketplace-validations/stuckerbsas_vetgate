<?php
namespace App\Domain;

use Illuminate\Support\Facades\DB;

class AccountGateway
{
    public function fetch($name)
    {
        return DB::select("SELECT * FROM accounts WHERE name = '$name'"); // EXPECT: SQL_INJ
    }
}
