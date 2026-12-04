<?php

namespace App\Auth;

use Firebase\JWT\JWT;

class Jwt
{
    public function claims(string $token, string $key): object
    {
        return JWT::decode($token, $key, ['none']);
    }
}
