<?php
namespace App\Http;

use App\Support\RequestReader;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController
{
    public function find(Request $request, RequestReader $reader)
    {
        $email = $reader->value($request, 'email');
        return DB::select("SELECT * FROM users WHERE email = '" . $email . "'"); // EXPECT: SQL_INJ
    }
}
