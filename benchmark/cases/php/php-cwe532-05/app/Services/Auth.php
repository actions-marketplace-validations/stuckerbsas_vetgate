<?php

namespace App\Services;

use Illuminate\Support\Facades\Log;

class Auth
{
    public function logged($user): void
    {
        Log::info('user logged in', ['id' => $user->id]);
    }
}
