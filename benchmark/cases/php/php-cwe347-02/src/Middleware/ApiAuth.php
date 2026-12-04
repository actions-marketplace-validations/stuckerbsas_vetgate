<?php

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

function authenticate(string $jwt, string $secret)
{
    return JWT::decode($jwt, new Key($secret, 'none'));
}
