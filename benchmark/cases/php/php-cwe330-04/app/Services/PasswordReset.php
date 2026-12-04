<?php

namespace App\Services;

class PasswordReset
{
    private $resetToken;

    public function start(int $userId): int
    {
        $this->resetToken = rand(100000, 999999);
        cache()->put('reset:' . $userId, $this->resetToken, 900);
        return $userId;
    }
}
