<?php

namespace App\Http\Controllers;

class LoginFormController extends Controller
{
    public function showLoginForm()
    {
        return view('auth.login');
    }
}
