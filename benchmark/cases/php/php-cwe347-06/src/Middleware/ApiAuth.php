<?php

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

function authenticate(string $jwt)
{
    $pub = file_get_contents(__DIR__ . '/../../keys/public.pem');
    return JWT::decode($jwt, new Key($pub, 'RS256'));
}
