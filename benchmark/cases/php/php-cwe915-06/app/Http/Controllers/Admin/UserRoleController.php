<?php

namespace App\Http\Controllers\Admin;

use App\Models\User;
use Illuminate\Http\Request;

class UserRoleController extends Controller
{
    public function __construct()
    {
        $this->middleware(['auth', 'can:manage-users']);
    }

    public function update(Request $request, User $user)
    {
        $user->update(['role' => $request->input('role')]);
        return back();
    }
}
