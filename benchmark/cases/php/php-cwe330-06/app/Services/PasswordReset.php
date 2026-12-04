<?php

namespace App\Services;

class PasswordReset
{
    public function code(): int
    {
        $resetToken = random_int(100000, 999999);
        return $resetToken;
    }
}
