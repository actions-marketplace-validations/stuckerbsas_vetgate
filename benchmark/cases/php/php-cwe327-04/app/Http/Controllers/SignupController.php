<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class SignupController extends Controller
{
    public function store(Request $request)
    {
        return User::create([
            'email' => $request->input('email'),
            'password' => md5($request->input('password')),
        ]);
    }
}
