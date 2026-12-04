<?php

namespace App\Auth;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

class Jwt
{
    public function claims(string $token): object
    {
        return JWT::decode($token, new Key(getenv('JWT_SECRET'), 'HS256'));
    }
}
