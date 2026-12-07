<?php
namespace App\Http;

use App\Support\Nav;
use Illuminate\Http\Request;

class LoginController
{
    public function done(Request $request)
    {
        Nav::go($request->query('next'));
    }
}
