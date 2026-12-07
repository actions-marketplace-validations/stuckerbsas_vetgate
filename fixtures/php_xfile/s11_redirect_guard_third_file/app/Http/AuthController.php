<?php
namespace App\Http;

use App\Support\SafeUrl;
use App\Support\Nav;
use Illuminate\Http\Request;

class AuthController
{
    public function done(Request $request)
    {
        Nav::go(SafeUrl::local($request->query('next')));
    }
}
