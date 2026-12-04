<?php

namespace App\Http\Controllers;

use App\Models\User;

class BackupController extends Controller
{
    public function downloadUsers()
    {
        $users = User::all();
        return response($users->toJson(), 200, [
            'Content-Disposition' => 'attachment; filename="users.json"',
        ]);
    }
}
