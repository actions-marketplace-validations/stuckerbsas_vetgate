<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class SignupController extends Controller
{
    public function signup(Request $request)
    {
        $data = $request->only(['name', 'email']);
        $data['password'] = bcrypt($request->input('password'));
        $data['role'] = 'member';
        return User::create($data);
    }

    public function listByRole(Request $request)
    {
        return User::where('role', $request->input('role'))->get();
    }
}
