<?php

namespace App\Http\Controllers\Auth;

use App\Models\User;
use Illuminate\Http\Request;

class RegisterController extends Controller
{
    public function register(Request $request)
    {
        $role = $request->input('role');
        if (!in_array($role, ['reader', 'author'], true)) {
            $role = 'reader';
        }
        return User::create([
            'email' => $request->input('email'),
            'password' => bcrypt($request->input('password')),
            'role' => $role,
        ]);
    }
}
