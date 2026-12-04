<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class ProfileController extends Controller
{
    public function update(Request $request)
    {
        $user = $request->user();
        $user->update([
            'name' => $request->input('name'),
            'role' => $request->input('role'),
        ]);
        return back()->with('status', 'saved');
    }
}
