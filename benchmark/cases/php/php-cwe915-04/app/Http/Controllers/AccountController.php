<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AccountController extends Controller
{
    public function save(Request $request)
    {
        $user = $request->user();
        $user->forceFill($request->all())->save();
        return redirect()->route('account.show');
    }
}
