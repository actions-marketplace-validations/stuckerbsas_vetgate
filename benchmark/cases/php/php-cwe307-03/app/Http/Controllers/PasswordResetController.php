<?php

namespace App\Http\Controllers;

use App\Models\User;
use Illuminate\Http\Request;

class PasswordResetController extends Controller
{
    public function reset(Request $request)
    {
        $user = User::where('email', $request->input('email'))->firstOrFail();
        if ($user->reset_token !== $request->input('token')) {
            abort(403);
        }
        $user->password = bcrypt($request->input('password'));
        $user->save();
        return response()->json(['ok' => true]);
    }
}
