<?php

function remember_me(string $token): void
{
    setcookie('auth_token', $token, [
        'expires' => time() + 86400 * 30,
        'path' => '/',
        'secure' => true,
        'httponly' => false,
        'samesite' => 'Lax',
    ]);
}
