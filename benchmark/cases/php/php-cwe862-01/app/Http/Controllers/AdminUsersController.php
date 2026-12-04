<?php

namespace App\Http\Controllers;

use App\Models\User;

class AdminUsersController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }

    public function index()
    {
        return view('admin.users', ['users' => User::paginate(50)]);
    }

    public function destroy(User $user)
    {
        $user->delete();
        return back();
    }
}
