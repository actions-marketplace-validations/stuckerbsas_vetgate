<?php

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

final class TokenReader
{
    public function read(string $token, string $k): array
    {
        $key = new Key($k, 'none');
        return (array) JWT::decode($token, $key);
    }
}
