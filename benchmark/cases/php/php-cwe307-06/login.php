<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\RateLimiter;

class LoginController extends Controller
{
    public function login(Request $request)
    {
        $key = 'login:' . $request->ip();
        if (RateLimiter::tooManyAttempts($key, 5)) {
            abort(429);
        }
        if (!Auth::attempt($request->only('email', 'password'))) {
            RateLimiter::hit($key);
            return back();
        }
        return redirect('/home');
    }
}
