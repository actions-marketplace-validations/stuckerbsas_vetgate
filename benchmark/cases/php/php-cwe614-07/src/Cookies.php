<?php

function remember_me(string $token): void
{
    setcookie('auth_token', $token, time() + 86400 * 30, '/', 'example.com', true, true);
}
