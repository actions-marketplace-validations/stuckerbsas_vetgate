<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AuthController extends Controller
{
    public function afterLogin(Request $request)
    {
        auth()->loginUsingId(1);
        return redirect($request->input('return_url'));
    }
}
